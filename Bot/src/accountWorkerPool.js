'use strict';

const { performance } = require('node:perf_hooks');
const crypto = require('node:crypto');
const fs = require('node:fs');
const { DirectXAdapter } = require('./directX');
const { SessionGuardRegistry } = require('./sessionGuard');
const { isChallengeOrLockedResult } = require('./queue');
const { resolveLegacyCookiePath } = require('./accounts');

const MAX_PROJECT_SESSIONS = 5;

function classifyPreparationFailure(err) {
  const code = String(err?.code || '').trim();
  const reason = String(err?.reason || err?.message || '').trim();
  const rawFailure = err?.accountFailure || null;
  const isChallenge = isChallengeOrLockedResult(err) || rawFailure === 'captcha' || code === 'DIRECT_X_CAPTCHA';
  const isBanned = rawFailure === 'banned' || err?.banned === true || err?.suspended === true || code === 'DIRECT_X_BANNED';

  let accountFailure = ['banned', 'captcha', 'cookie_expired', 'auth_rejected', 'auth_session_unverified'].includes(rawFailure)
    ? rawFailure
    : (isBanned ? 'banned' : (isChallenge ? 'captcha' : null));

  let reasonCode;
  if (isBanned) {
    reasonCode = 'BANNED';
  } else if (isChallenge) {
    reasonCode = 'CAPTCHA_REQUIRED';
  } else if (code === 'MAX_PROJECT_SESSIONS_EXCEEDED') {
    reasonCode = 'MAX_SESSIONS_REACHED';
  } else if (
    /^(VPN_|PROXY_|SOCKS_)/.test(code) ||
    /container_not_healthy|proxy_unreachable|ip_leak_detected|server_ip_unavailable|no_slot_allocated|vpn_not_ready/i.test(`${code} ${reason}`)
  ) {
    reasonCode = 'VPN_ROUTE_UNHEALTHY';
  } else if (
    ['WORKER_SESSION_UNVERIFIED', 'DIRECT_X_SESSION_UNVERIFIED', 'DIRECT_X_IDENTITY_READ_UNAVAILABLE', 'DIRECT_X_AUTH_IDENTITY_INVALID', 'ACCOUNT_REVISION_MISMATCH'].includes(code) ||
    ['cookie_expired', 'auth_rejected', 'auth_session_unverified'].includes(accountFailure) ||
    /session_unverified|cookie_expired|auth_rejected/i.test(`${code} ${reason}`)
  ) {
    reasonCode = 'SESSION_UNVERIFIED';
  } else {
    reasonCode = code || 'WORKER_PREPARATION_FAILED';
  }

  return {
    reasonCode,
    detailCode: code || reasonCode,
    reason: reason || code || reasonCode,
    accountFailure
  };
}

function defaultAccountRevision(account) {
  return JSON.stringify(['cookieFile', 'enabled', 'needsOwnerCaptcha', 'checkGeneration'].map(k => account?.[k]));
}

class AccountWorkerPool {
  constructor({
    maxWorkers = MAX_PROJECT_SESSIONS,
    adapterFactory = null,
    vpnSlots,
    logger = console,
    accountRevision = defaultAccountRevision,
    closeTimeoutMs = 5000,
    sessionGuardRegistry = null,
    cleanupRetryMs = 250
  } = {}) {
    this.maxWorkers = Math.min(
      MAX_PROJECT_SESSIONS,
      Math.max(1, Number.isInteger(maxWorkers) ? maxWorkers : MAX_PROJECT_SESSIONS)
    );
    this.adapterFactory = adapterFactory;
    this.vpnSlots = vpnSlots;
    this.logger = logger;
    this.accountRevision = accountRevision;
    this.closeTimeoutMs = closeTimeoutMs;
    this.sessionGuardRegistry = sessionGuardRegistry;
    this.cleanupRetryMs = Math.max(25, Math.min(5000, Number.isFinite(cleanupRetryMs) ? cleanupRetryMs : 250));

    this.committedRevisions = new Map(); // opaque revisions supplied only after durable commit
    this.workers = new Map(); // accountId -> WorkerRecord
    this.draining = new Map(); // accountId -> Promise<void>
    this.pendingOpenTasks = new Map(); // accountId -> Promise<WorkerRecord>
    this.preparations = new Map(); // runPreparationId -> Set<accountId>
    this.activeRunId = null;
    this.generation = 1;
    this.fenced = false;
    this.closed = false;

    // Clean up startup orphans
    this.startupReady = this.cleanStartupOrphans();
    // Keep rejection observed until an admission method awaits and fails closed.
    this.startupReady.catch(() => {});
  }

  async cleanStartupOrphans() {
    if (this.sessionGuardRegistry === false) {
      return { purged: 0 };
    }
    try {
      const registry = this.sessionGuardRegistry || new SessionGuardRegistry();
      try { return await registry.reconcileOrphans(); }
      finally { if (!this.sessionGuardRegistry) await registry.close(); }
    } catch (err) {
      this.logger.warn?.(JSON.stringify({ event: 'orphan_cleanup_warning', code: err?.code }));
      throw err;
    }
  }

  get activeCount() {
    return this.workers.size; // draining records remain owned in workers, never double-count them
  }

  get totalAllocated() {
    return this.activeCount + this.pendingOpenTasks.size;
  }

  hasWorker(accountId) {
    const w = this.workers.get(String(accountId));
    return Boolean(w && w.state !== 'draining' && !this.draining.has(String(accountId)));
  }

  getWorker(accountId) {
    const w = this.workers.get(String(accountId));
    if (!w || w.state === 'draining' || this.draining.has(String(accountId))) return null;
    return {
      accountId: w.accountId,
      slot: w.slot,
      userId: w.userId,
      username: w.username,
      cookieFingerprint: w.cookieFingerprint,
      accountRevision: w.accountRevision,
      localOnly: w.localOnly,
      routeIdentity: w.routeIdentity,
      identity: w.session?.identity,
      receipt: w.session?.receipt,
      busy: w.busy,
      state: w.state
    };
  }

  fenceAdmission() {
    this.fenced = true;
  }

  _assertCommittedRevision(accountId, revision) {
    const committed = this.committedRevisions.get(String(accountId));
    if (committed !== undefined && revision !== committed) {
      throw Object.assign(new Error('Account credentials changed after snapshot'), { code: 'ACCOUNT_REVISION_MISMATCH' });
    }
  }

  invalidateAccounts(accounts) {
    // Install every fence synchronously, before returning or awaiting cleanup.
    for (const account of accounts || []) {
      const id = String(account.id);
      this.committedRevisions.set(id, this.accountRevision(account));
      const worker = this.workers.get(id);
      if (worker && worker.accountRevision !== this.accountRevision(account)) worker.state = 'draining';
    }
    const cleanup = Promise.all((accounts || []).map(account => {
      const id = String(account.id), worker = this.workers.get(id), pending = this.pendingOpenTasks.get(id);
      const revision = this.accountRevision(account);
      return ((worker && worker.accountRevision !== revision) || (pending && pending.accountRevision !== revision)) ? this.drain(id) : undefined;
    }));
    cleanup.catch(() => {}); // failed cleanup remains quarantined by the pool
    return cleanup;
  }

  _validateSession({ session, account, route, expectedSlot }) {
    if (!session || typeof session !== 'object' || session.closed) {
      return { valid: false, reason: 'SESSION_MISSING_OR_CLOSED' };
    }
    if (session.state !== 'authenticated') {
      return { valid: false, reason: `SESSION_STATE_INVALID: ${session.state}` };
    }

    const identity = session.identity;
    if (!identity || typeof identity !== 'object' || identity.authenticated !== true) {
      return { valid: false, reason: 'IDENTITY_NOT_AUTHENTICATED' };
    }
    if (!identity.userId || !/^\d+$/.test(String(identity.userId))) {
      return { valid: false, reason: 'IDENTITY_USERID_INVALID' };
    }
    if (typeof identity.username !== 'string' || !identity.username.trim()) {
      return { valid: false, reason: 'IDENTITY_USERNAME_INVALID' };
    }
    if (['challenge', 'locked', 'captcha', 'suspended', 'banned', 'restricted', 'accountFailure'].some(k => Boolean(identity[k]))) {
      return { valid: false, reason: 'IDENTITY_FAILURE_FLAG_SET' };
    }

    // Account identity matching if configured
    if (account?.userId && String(identity.userId) !== String(account.userId)) {
      return { valid: false, reason: 'IDENTITY_USERID_MISMATCH' };
    }
    if (account?.username && identity.username.toLowerCase() !== String(account.username).toLowerCase()) {
      return { valid: false, reason: 'IDENTITY_USERNAME_MISMATCH' };
    }

    // Valid cookie binding receipt requirement
    const receipt = session.receipt;
    if (!receipt || typeof receipt !== 'object') {
      return { valid: false, reason: 'RECEIPT_MISSING' };
    }
    if (receipt.userId != null && String(receipt.userId) !== String(identity.userId)) {
      return { valid: false, reason: 'RECEIPT_USERID_MISMATCH' };
    }
    if (receipt.username != null && String(receipt.username).toLowerCase() !== identity.username.toLowerCase()) {
      return { valid: false, reason: 'RECEIPT_USERNAME_MISMATCH' };
    }

    // Cookie fingerprint matching
    const identityFp = identity.cookieFingerprint;
    const receiptFp = receipt.cookieFingerprint;
    if (identityFp && receiptFp && identityFp !== receiptFp) {
      return { valid: false, reason: 'COOKIE_FINGERPRINT_MISMATCH' };
    }
    if (account?.cookieFingerprint) {
      if (identityFp && account.cookieFingerprint !== identityFp) {
        return { valid: false, reason: 'ACCOUNT_FINGERPRINT_MISMATCH' };
      }
      if (receiptFp && account.cookieFingerprint !== receiptFp) {
        return { valid: false, reason: 'ACCOUNT_FINGERPRINT_MISMATCH' };
      }
    }

    // Route identity matching
    const slot = Number.isInteger(route?.slot) ? route.slot : (expectedSlot ?? 0);
    const routeIdentity = route?.exitIp || route?.proxy || (slot != null ? String(slot) : null);

    if (session.routeIdentity && routeIdentity && session.routeIdentity !== routeIdentity) {
      return { valid: false, reason: 'SESSION_ROUTE_IDENTITY_MISMATCH' };
    }
    if (receipt.routeIdentity && routeIdentity && receipt.routeIdentity !== routeIdentity) {
      return { valid: false, reason: 'RECEIPT_ROUTE_IDENTITY_MISMATCH' };
    }
    if (identity.routeIdentity && routeIdentity && identity.routeIdentity !== routeIdentity) {
      return { valid: false, reason: 'IDENTITY_ROUTE_IDENTITY_MISMATCH' };
    }
    if (session.slot != null && slot != null && session.slot !== slot) {
      return { valid: false, reason: 'SESSION_SLOT_MISMATCH' };
    }
    if (receipt.slot != null && slot != null && receipt.slot !== slot) {
      return { valid: false, reason: 'RECEIPT_SLOT_MISMATCH' };
    }
    if (route?.slot != null && expectedSlot != null && route.slot !== expectedSlot) {
      return { valid: false, reason: 'ROUTE_SLOT_MISMATCH' };
    }

    let cookieFingerprint = identityFp || receiptFp || account?.cookieFingerprint || '';
    if (!cookieFingerprint && account?.cookieFile) {
      try {
        const resolvedCookiePath = resolveLegacyCookiePath(account.cookieFile);
        if (fs.existsSync(resolvedCookiePath)) {
          const content = fs.readFileSync(resolvedCookiePath, 'utf8');
          cookieFingerprint = crypto.createHash('sha256').update(content.trim()).digest('hex');
        }
      } catch {}
    }

    return { valid: true, identity, receipt, slot, routeIdentity, cookieFingerprint };
  }

  async prepareCycle({
    state,
    accountIds = null,
    snapshot = null,
    signal = null,
    allowPartialReadiness = false,
    concurrency = null
  } = {}) {
    await this.startupReady;
    const prepStartedAt = performance.now();
    if (this.fenced || this.closed) {
      return {
        ready: false,
        allReady: false,
        partial: false,
        allowPartialReadiness: Boolean(allowPartialReadiness),
        reasons: ['مجمع العمال مغلق أو متوقف'],
        ids: [],
        receipt: null,
        failures: Object.freeze([]),
        blocked: Object.freeze([]),
        timings: Object.freeze({ totalMs: 0, perAccount: Object.freeze({}) })
      };
    }
    if (signal?.aborted) {
      throw Object.assign(new Error('Preparation aborted'), { code: 'PREPARATION_ABORTED' });
    }

    const stateAccounts = state?.accounts || [];
    const targetIds = accountIds ? new Set(accountIds.map(String)) : null;

    const rawCandidates = stateAccounts.filter(a => {
      if (targetIds && !targetIds.has(String(a.id))) return false;
      if (a.enabled === false) return false;
      if (a.needsOwnerCaptcha || a.status === 'معزول (3 إخفاقات)' || (a.failures || 0) >= 3) return false;
      if (['challenge', 'locked', 'captcha', 'suspended', 'banned', 'accountFailure'].some(k => Boolean(a[k]))) return false;
      if (typeof a.cookieFile !== 'string' || !a.cookieFile.trim()) return false;
      if (!Number.isInteger(state?.vpnSlots?.[String(a.id)])) return false;
      return true;
    });

    // Deduplicate candidate accounts by normalized ID to prevent duplicate sessions.
    const candidates = [];
    const seenCandidateIds = new Set();
    for (const acc of rawCandidates) {
      const id = String(acc.id);
      if (seenCandidateIds.has(id)) continue;
      seenCandidateIds.add(id);
      candidates.push(acc);
    }

    const runPreparationId = crypto.randomUUID();
    const preparedIds = new Set();
    const reasons = [];
    const failures = [];
    const perAccountTimings = {};

    // Evict stale idle non-candidate workers before computing remaining slot capacity
    const candidateIdSet = new Set(candidates.map(c => String(c.id)));
    const staleIdleNonCandidates = [];
    for (const [id, worker] of this.workers.entries()) {
      if (!candidateIdSet.has(id) && !worker?.busy && worker?.state !== 'borrowed' && worker?.state !== 'draining' && !this.draining.has(id)) {
        staleIdleNonCandidates.push(id);
      }
    }
    if (staleIdleNonCandidates.length > 0) {
      await Promise.allSettled(staleIdleNonCandidates.map(id => this.drain(id)));
      if (this.closed || this.fenced || signal?.aborted) {
        return {
          ready: false,
          allReady: false,
          partial: false,
          allowPartialReadiness: Boolean(allowPartialReadiness),
          reasons: ['مجمع العمال متوقف'],
          ids: [],
          receipt: null,
          failures: Object.freeze([]),
          blocked: Object.freeze([]),
          timings: Object.freeze({
            totalMs: Math.max(0, Math.round(performance.now() - prepStartedAt)),
            perAccount: Object.freeze(perAccountTimings)
          })
        };
      }
    }

    // Bound candidate selection by remaining capacity under maxWorkers (<= 5),
    // accounting for active, spawning (pendingOpenTasks), and draining workers without double-counting.
    const occupiedIds = new Set([
      ...this.workers.keys(),
      ...this.pendingOpenTasks.keys(),
      ...this.draining.keys()
    ]);
    let usedSlots = occupiedIds.size;
    const eligibleCandidates = [];
    const skippedCandidates = [];
    for (const candidate of candidates) {
      const accId = String(candidate.id);
      if (occupiedIds.has(accId)) {
        eligibleCandidates.push(candidate);
      } else if (usedSlots < this.maxWorkers) {
        eligibleCandidates.push(candidate);
        usedSlots++;
      } else {
        skippedCandidates.push(candidate);
      }
    }
    for (const skipped of skippedCandidates) {
      const accId = String(skipped.id);
      perAccountTimings[accId] = Object.freeze({
        durationMs: 0,
        status: 'skipped',
        reasonCode: 'MAX_SESSIONS_REACHED',
        detailCode: 'MAX_PROJECT_SESSIONS_EXCEEDED',
        slot: Number.isInteger(state?.vpnSlots?.[accId]) ? state.vpnSlots[accId] : null
      });
    }

    const prepareOne = async account => {
      if (signal?.aborted || this.closed || this.fenced) return;
      const accId = String(account.id);
      const accStartedAt = performance.now();

      const existing = this.workers.get(accId);
      const currentRevision = this.accountRevision(account);
      try { this._assertCommittedRevision(accId, currentRevision); } catch (revErr) {
        const durationMs = Math.max(0, Math.round(performance.now() - accStartedAt));
        const diag = classifyPreparationFailure(revErr);
        failures.push(Object.freeze({
          accountId: accId,
          accountRevision: currentRevision,
          code: revErr?.code || 'ACCOUNT_REVISION_MISMATCH',
          reasonCode: diag.reasonCode,
          detailCode: diag.detailCode,
          reason: diag.reason,
          slot: Number.isInteger(state?.vpnSlots?.[accId]) ? state.vpnSlots[accId] : null,
          durationMs,
          accountFailure: diag.accountFailure,
          cleanupVerified: true
        }));
        perAccountTimings[accId] = Object.freeze({
          durationMs,
          status: 'failed',
          reasonCode: diag.reasonCode,
          detailCode: diag.detailCode,
          slot: Number.isInteger(state?.vpnSlots?.[accId]) ? state.vpnSlots[accId] : null
        });
        reasons.push(`تغيرت بيانات الحساب ${account.username || accId}`);
        return;
      }
      const expectedSlot = Number.isInteger(state?.vpnSlots?.[accId]) ? state.vpnSlots[accId] : null;

      if (existing && existing.state !== 'draining' && !this.draining.has(accId)) {
        // Check if revision or slot changed
        if (existing.accountRevision === currentRevision && (expectedSlot == null || existing.slot === expectedSlot)) {
          preparedIds.add(accId);
          existing.preparationId = runPreparationId;
          perAccountTimings[accId] = Object.freeze({
            durationMs: Math.max(0, Math.round(performance.now() - accStartedAt)),
            status: 'reused',
            reasonCode: null,
            detailCode: null,
            slot: existing.slot ?? expectedSlot
          });
          return;
        } else {
          // Invalidate and drain old worker before replacing
          try {
            await this.drain(accId);
          } catch (drainErr) {
            const durationMs = Math.max(0, Math.round(performance.now() - accStartedAt));
            const diag = classifyPreparationFailure(drainErr);
            this.logger.warn?.(JSON.stringify({
              event: 'worker_prepare_drain_failed',
              accountId: accId,
              code: drainErr?.code,
              error: drainErr?.message
            }));
            failures.push(Object.freeze({
              accountId: accId,
              accountRevision: currentRevision,
              code: drainErr?.code || 'POOL_CLEANUP_PENDING',
              reasonCode: diag.reasonCode,
              detailCode: diag.detailCode,
              reason: diag.reason,
              slot: expectedSlot,
              durationMs,
              accountFailure: diag.accountFailure,
              cleanupVerified: false
            }));
            perAccountTimings[accId] = Object.freeze({
              durationMs,
              status: 'failed',
              reasonCode: diag.reasonCode,
              detailCode: diag.detailCode,
              slot: expectedSlot
            });
            reasons.push(`تعذر إغلاق العامل السابق للحساب ${account.username || accId}`);
            return;
          }
        }
      }

      if (!this.pendingOpenTasks.has(accId) && this.activeCount + this.pendingOpenTasks.size >= this.maxWorkers) {
        const durationMs = Math.max(0, Math.round(performance.now() - accStartedAt));
        failures.push(Object.freeze({
          accountId: accId,
          accountRevision: currentRevision,
          code: 'MAX_PROJECT_SESSIONS_EXCEEDED',
          reasonCode: 'MAX_SESSIONS_REACHED',
          detailCode: 'MAX_PROJECT_SESSIONS_EXCEEDED',
          reason: `Pool capacity limit of ${this.maxWorkers} reached`,
          slot: expectedSlot,
          durationMs,
          accountFailure: null,
          cleanupVerified: true
        }));
        perAccountTimings[accId] = Object.freeze({
          durationMs,
          status: 'failed',
          reasonCode: 'MAX_SESSIONS_REACHED',
          detailCode: 'MAX_PROJECT_SESSIONS_EXCEEDED',
          slot: expectedSlot
        });
        reasons.push(`تم بلوغ الحد الأقصى للجلسات (${this.maxWorkers})؛ تعذر تجهيز الحساب ${account.username || accId}`);
        return;
      }

      // Open new worker
      try {
        const openedWorker = await this._admitWorker({ account, expectedSlot, runPreparationId, signal });
        preparedIds.add(accId);
        perAccountTimings[accId] = Object.freeze({
          durationMs: Math.max(0, Math.round(performance.now() - accStartedAt)),
          status: 'ready',
          reasonCode: null,
          detailCode: null,
          slot: Number.isInteger(openedWorker?.slot) ? openedWorker.slot : expectedSlot
        });
      } catch (err) {
        const durationMs = Math.max(0, Math.round(performance.now() - accStartedAt));
        const diag = classifyPreparationFailure(err);
        this.logger.warn?.(JSON.stringify({
          event: 'worker_prepare_failed',
          accountId: accId,
          code: err?.code,
          reasonCode: diag.reasonCode,
          error: err?.message
        }));
        failures.push(Object.freeze({
          accountId: accId,
          accountRevision: currentRevision,
          code: err?.code || 'WORKER_PREPARATION_FAILED',
          reasonCode: diag.reasonCode,
          detailCode: diag.detailCode,
          reason: diag.reason,
          slot: Number.isInteger(err?.slot) ? err.slot : expectedSlot,
          durationMs,
          accountFailure: diag.accountFailure,
          cleanupVerified: err?.cleanupVerified === true || err?.code !== 'DIRECT_X_CLEANUP_UNVERIFIED'
        }));
        perAccountTimings[accId] = Object.freeze({
          durationMs,
          status: 'failed',
          reasonCode: diag.reasonCode,
          detailCode: diag.detailCode,
          slot: Number.isInteger(err?.slot) ? err.slot : expectedSlot
        });
        reasons.push(`فشل تجهيز العامل للحساب ${account.username || accId}`);
      }
    };

    const concurrencyLimit = Math.max(
      1,
      Math.min(
        this.maxWorkers,
        MAX_PROJECT_SESSIONS,
        Number.isInteger(concurrency) && concurrency > 0 ? concurrency : this.maxWorkers,
        eligibleCandidates.length || 1
      )
    );
    let cursor = 0;
    const workers = Array.from({ length: Math.min(concurrencyLimit, eligibleCandidates.length) }, async () => {
      while (!signal?.aborted && !this.closed && !this.fenced) {
        const idx = cursor++;
        if (idx >= eligibleCandidates.length) break;
        await prepareOne(eligibleCandidates[idx]);
      }
    });
    await Promise.all(workers);

    if (this.closed || this.fenced || signal?.aborted) {
      if (preparedIds.size > 0) {
        this.preparations.set(runPreparationId, preparedIds);
        await this.discardPreparation(runPreparationId, signal?.aborted ? 'preparation_aborted' : 'pool_fenced');
      }
      return {
        ready: false,
        allReady: false,
        partial: false,
        allowPartialReadiness: Boolean(allowPartialReadiness),
        reasons: ['مجمع العمال متوقف'],
        ids: [],
        receipt: null,
        failures: Object.freeze(failures),
        blocked: Object.freeze([...failures]),
        timings: Object.freeze({
          totalMs: Math.max(0, Math.round(performance.now() - prepStartedAt)),
          perAccount: Object.freeze(perAccountTimings)
        })
      };
    }
    this.preparations.set(runPreparationId, preparedIds);

    const readyWorkers = Array.from(preparedIds)
      .map(id => this.workers.get(id))
      .filter(w => w && w.state !== 'draining' && (!this.committedRevisions.has(w.accountId) || this.committedRevisions.get(w.accountId) === w.accountRevision));

    const isReady = readyWorkers.length > 0;
    if (!isReady && !reasons.length) {
      reasons.push('لا يوجد حسابات جاهزة لتشغيل العمال');
    }

    const totalMs = Math.max(0, Math.round(performance.now() - prepStartedAt));
    const receipt = isReady ? Object.freeze({
      kind: 'worker_pool_readiness',
      version: 1,
      runPreparationId,
      preparedAt: new Date().toISOString(),
      generation: this.generation,
      workers: Object.freeze(readyWorkers.map(w => Object.freeze({
        accountId: w.accountId,
        slot: w.slot,
        userId: w.userId,
        username: w.username,
        cookieFingerprint: w.cookieFingerprint,
        accountRevision: w.accountRevision,
        localOnly: w.localOnly,
        routeIdentity: w.routeIdentity
      })))
    }) : null;

    return {
      ready: isReady,
      allReady: isReady && failures.length === 0,
      partial: isReady && failures.length > 0,
      allowPartialReadiness: Boolean(allowPartialReadiness),
      reasons: isReady ? [] : reasons,
      ids: readyWorkers.map(w => w.accountId),
      receipt,
      failures: Object.freeze(failures),
      blocked: Object.freeze([...failures]),
      timings: Object.freeze({
        totalMs,
        perAccount: Object.freeze(perAccountTimings)
      }),
      commit: (runId) => {
        this.bindRun(runId, runPreparationId);
      },
      discard: async (reason) => {
        await this.discardPreparation(runPreparationId, reason);
      }
    };
  }

  async _drainWorker(worker) {
    if (!worker) return;
    worker.state = 'draining';
    if (worker.cleanupTimer) {
      clearTimeout(worker.cleanupTimer);
      worker.cleanupTimer = null;
    }

    try {
      // A borrowed session may own an unresolved CreateTweet. No timeout is
      // permission to kill it; the existing lease owns settlement and release.
      if (worker.busy) await new Promise(resolve => { worker.onLeaseReleased = resolve; });
      if (worker.adapter && worker.session) {
        await worker.adapter.close({ session: worker.session, timeoutMs: this.closeTimeoutMs });
      }
      if (!worker.routeReleased) {
        await worker.route?.release?.();
        worker.routeReleased = true;
      }
      if (this.workers.get(worker.accountId) === worker) {
        this.workers.delete(worker.accountId);
      }
      this.generation++;
    } catch (err) {
      this.logger.error?.(JSON.stringify({ event: 'worker_cleanup_pending', accountId: worker.accountId, code: err?.code }));
      this._scheduleCleanup(worker);
      throw Object.assign(new Error('Worker cleanup remains unverified'), {
        code: 'POOL_CLEANUP_PENDING',
        causeCode: err?.code
      });
    }
  }

  async _openWorker({ account, expectedSlot, runPreparationId, signal }) {
    const accId = String(account.id);
    let route = null;

    if (typeof this.vpnSlots?.acquireRoute === 'function') {
      route = await this.vpnSlots.acquireRoute(accId, { signal });
    } else if (typeof this.vpnSlots?.ensure === 'function') {
      route = await this.vpnSlots.ensure(accId, { signal });
    } else {
      route = { slot: expectedSlot ?? 0, proxy: null, exitIp: null, release() {} };
    }

    const slot = Number.isInteger(route?.slot) ? route.slot : (expectedSlot ?? 0);
    const adapter = this.adapterFactory ? this.adapterFactory() : new DirectXAdapter({ allowPublish: true, sessionGuardRegistry: this.sessionGuardRegistry });

    let session;
    try {
      session = await adapter.open({
        account,
        proxy: route.proxy,
        slot,
        expectedVpnBinding: route.bindingId ? {slot,bindingId:route.bindingId} : null,
        signal
      });
    } catch (openErr) {
      if (openErr?.code === 'DIRECT_X_CLEANUP_UNVERIFIED' && openErr.session) {
        const quarantined = {
          accountId: accId,
          slot,
          userId: null,
          username: account.username || null,
          cookieFingerprint: '',
          accountRevision: this.accountRevision(account),
          localOnly: false,
          routeIdentity: route?.exitIp || route?.proxy || String(slot),
          session: openErr.session,
          adapter,
          route,
          busy: false,
          state: 'draining',
          preparationId: runPreparationId,
          createdAt: Date.now()
        };
        this.workers.set(accId, quarantined);
        this._scheduleCleanup(quarantined);
        throw openErr;
      }
      await Promise.resolve(route?.release?.()).catch(() => {});
      throw openErr;
    }

    // A blocked adapter session is normally already closed. Preserve only its
    // bounded classification before generic validation loses that evidence.
    const explicitChallengeFlag = Boolean(session?.identity?.challenge || session?.identity?.locked || session?.identity?.captcha);
    const accountFailure = session?.state === 'blocked' && session?.identity?.authenticated === false
      ? (['banned', 'captcha', 'cookie_expired', 'auth_rejected', 'auth_session_unverified'].includes(session?.identity?.accountFailure)
        ? session.identity.accountFailure
        : ((session?.identity?.accountFailure !== 'unknown' || explicitChallengeFlag) && isChallengeOrLockedResult(session?.identity)
          ? 'captcha'
          : null))
      : null;
    const check = this._validateSession({ session, account, route, expectedSlot });

    const worker = {
      accountId: accId,
      slot: check.valid ? check.slot : slot,
      userId: check.valid ? (check.identity.userId || null) : (session?.identity?.userId || null),
      username: check.valid ? (check.identity.username || null) : (session?.identity?.username || null),
      cookieFingerprint: check.valid ? check.cookieFingerprint : (session?.identity?.cookieFingerprint || session?.receipt?.cookieFingerprint || ''),
      accountRevision: this.accountRevision(account),
      localOnly: Boolean(check.valid ? (check.identity.localOnly || check.receipt.localOnly) : false),
      routeIdentity: check.valid ? check.routeIdentity : (route?.exitIp || route?.proxy || String(slot)),
      session,
      adapter,
      route,
      busy: false,
      state: check.valid ? 'idle' : 'draining',
      preparationId: runPreparationId,
      createdAt: Date.now()
    };

    if (!check.valid) {
      // Keep ownership until cleanup is positively verified, including rejection.
      this.workers.set(accId, worker);
      await this._drainWorker(worker);
      throw Object.assign(
        new Error(`Returned session is not usable: ${check.reason}`),
        { code: 'WORKER_SESSION_UNVERIFIED', reason: check.reason, accountFailure, cleanupVerified: true }
      );
    }

    this.generation++;
    return worker;
  }

  async getOrOpenWorker({ account, state = null, signal = null } = {}) {
    await this.startupReady;
    if (this.fenced || this.closed) {
      throw Object.assign(new Error('POOL_FENCED: Pool admission fenced or pool closed'), { code: 'POOL_FENCED' });
    }
    if (signal?.aborted) {
      throw Object.assign(new Error('OPEN_ABORTED: Open aborted'), { code: 'OPEN_ABORTED' });
    }
    const accId = String(account.id);
    const existing = this.workers.get(accId);
    const currentRevision = this.accountRevision(account);
    this._assertCommittedRevision(accId, currentRevision);
    const expectedSlot = Number.isInteger(state?.vpnSlots?.[accId]) ? state.vpnSlots[accId] : null;

    if (existing && existing.state !== 'draining' && !this.draining.has(accId)) {
      if (existing.accountRevision === currentRevision && (expectedSlot == null || existing.slot === expectedSlot)) {
        return existing;
      }
      // Never wait on a busy publisher to admit replacement credentials.
      if (existing.busy) {
        this.drain(accId).catch(() => {});
        throw Object.assign(new Error('Prior worker still borrowed'), { code: 'ACCOUNT_WORKER_DRAINING' });
      }
      await this.drain(accId);
      this._assertCommittedRevision(accId, currentRevision);
    }
    if (this.workers.has(accId) || this.draining.has(accId)) {
      throw Object.assign(new Error('Prior worker cleanup pending'), { code: 'ACCOUNT_WORKER_DRAINING' });
    }
    if (this.pendingOpenTasks.has(accId)) {
      const pending = this.pendingOpenTasks.get(accId);
      if (pending.accountRevision !== currentRevision) throw Object.assign(new Error('Different credentials opening'), { code: 'ACCOUNT_REVISION_MISMATCH' });
      return pending;
    }
    if (this.activeCount + this.pendingOpenTasks.size >= this.maxWorkers) {
      throw Object.assign(new Error(`MAX_PROJECT_SESSIONS_EXCEEDED: Pool capacity limit of ${this.maxWorkers} reached`), { code: 'MAX_PROJECT_SESSIONS_EXCEEDED' });
    }
    return this._admitWorker({ account, expectedSlot, runPreparationId: null, signal });
  }

  _admitWorker({ account, expectedSlot, runPreparationId, signal }) {
    const accId = String(account.id);
    if (this.closed || this.fenced || signal?.aborted) {
      return Promise.reject(Object.assign(new Error('Pool admission fenced'), { code: 'POOL_FENCED' }));
    }
    const revision = this.accountRevision(account);
    try { this._assertCommittedRevision(accId, revision); } catch (error) { return Promise.reject(error); }
    if (this.pendingOpenTasks.has(accId)) {
      const pending = this.pendingOpenTasks.get(accId);
      return pending.accountRevision === revision ? pending : Promise.reject(Object.assign(new Error('Different credentials opening'), { code: 'ACCOUNT_REVISION_MISMATCH' }));
    }
    if (this.workers.has(accId) || this.draining.has(accId)) {
      return Promise.reject(Object.assign(new Error('Prior worker cleanup pending'), { code: 'ACCOUNT_WORKER_DRAINING' }));
    }
    if (this.activeCount + this.pendingOpenTasks.size >= this.maxWorkers) {
      return Promise.reject(Object.assign(new Error(`MAX_PROJECT_SESSIONS_EXCEEDED: Pool capacity limit of ${this.maxWorkers} reached`), { code: 'MAX_PROJECT_SESSIONS_EXCEEDED' }));
    }

    const openPromise = Promise.resolve().then(async () => {
      let worker;
      try {
        worker = await this._openWorker({ account, expectedSlot, runPreparationId, signal });
      } finally {
        if (this.pendingOpenTasks.get(accId) === openPromise) {
          this.pendingOpenTasks.delete(accId);
        }
      }
      this.workers.set(accId, worker); // own the cleanup handle before any post-open await
      if (this.closed || this.fenced || this.draining.has(accId) || signal?.aborted || (this.committedRevisions.has(accId) && this.committedRevisions.get(accId) !== revision)) {
        await this._drainWorker(worker);
        throw Object.assign(new Error('Pool fenced during open'), { code: 'POOL_FENCED' });
      }
      return worker;
    });

    openPromise.accountRevision = revision;
    this.pendingOpenTasks.set(accId, openPromise);
    return openPromise;
  }

  async prepareAccount({ account, state = null, signal = null } = {}) {
    return this.getOrOpenWorker({ account, state, signal });
  }

  bindRun(runId, runPreparationId) {
    this.activeRunId = runId;
    const preparedIds = this.preparations.get(runPreparationId);
    if (preparedIds) {
      for (const id of preparedIds) {
        const w = this.workers.get(id);
        if (w && w.preparationId === runPreparationId) {
          w.preparationId = null;
          w.committedRunId = runId;
        }
      }
      this.preparations.delete(runPreparationId);
    }
  }

  async discardPreparation(runPreparationId, reason) {
    const preparedIds = this.preparations.get(runPreparationId);
    if (!preparedIds) return;

    this.preparations.delete(runPreparationId);
    const drainTasks = [];

    for (const id of preparedIds) {
      const w = this.workers.get(id);
      if (w && w.preparationId === runPreparationId) {
        drainTasks.push(this.drain(id));
      }
    }

    await Promise.allSettled(drainTasks);
  }

  async borrow(accountId, options = {}) {
    if (this.fenced || this.closed) {
      throw Object.assign(new Error('POOL_FENCED: Pool admission fenced or pool closed'), { code: 'POOL_FENCED' });
    }
    const signal = options?.signal;
    if (signal?.aborted) {
      throw Object.assign(new Error('BORROW_ABORTED: Borrow aborted'), { code: 'BORROW_ABORTED' });
    }

    const accId = String(accountId);

    // Reject borrowing an account worker for another account
    const requestedTarget = options?.targetAccountId || options?.forAccountId || options?.account?.id || (options?.accountId && String(options.accountId) !== accId ? options.accountId : null);
    if (requestedTarget && String(requestedTarget) !== accId) {
      throw Object.assign(
        new Error(`ACCOUNT_WORKER_MISMATCH: Cannot borrow worker for account ${accId} to serve account ${requestedTarget}`),
        { code: 'ACCOUNT_WORKER_MISMATCH' }
      );
    }

    const worker = this.workers.get(accId);

    if (!worker) {
      throw Object.assign(new Error(`ACCOUNT_WORKER_NOT_FOUND: No active worker found for account ${accId}`), { code: 'ACCOUNT_WORKER_NOT_FOUND' });
    }
    if (worker.state === 'draining' || this.draining.has(accId)) {
      throw Object.assign(new Error(`ACCOUNT_WORKER_DRAINING: Worker for account ${accId} is draining`), { code: 'ACCOUNT_WORKER_DRAINING' });
    }
    if (worker.busy || worker.state === 'borrowed') {
      throw Object.assign(new Error(`ACCOUNT_WORKER_BUSY: Worker for account ${accId} is already borrowed`), { code: 'ACCOUNT_WORKER_BUSY' });
    }

    this._assertCommittedRevision(accId, worker.accountRevision);
    // Verify expected revision or slot if specified
    if (options?.expectedRevision && worker.accountRevision !== options.expectedRevision) {
      throw Object.assign(new Error(`ACCOUNT_REVISION_MISMATCH: Worker revision mismatch for account ${accId}`), { code: 'ACCOUNT_REVISION_MISMATCH' });
    }
    if (options?.expectedSlot != null && worker.slot !== options.expectedSlot) {
      throw Object.assign(new Error(`ROUTE_SLOT_MISMATCH: Worker slot mismatch for account ${accId}`), { code: 'ROUTE_SLOT_MISMATCH' });
    }

    worker.busy = true;
    worker.state = 'borrowed';

    let released = false, publishing = null;
    const lease = {
      worker,
      session: worker.session,
      adapter: worker.adapter,
      route: worker.route,
      publish: async (opts = {}) => {
        if (this.fenced || this.closed) {
          throw Object.assign(new Error('Pool fenced during publish'), { code: 'POOL_FENCED' });
        }
        if (released) {
          throw Object.assign(new Error('Lease already released'), { code: 'LEASE_ALREADY_RELEASED' });
        }
        if (publishing) throw Object.assign(new Error('Lease publish already in flight'), { code: 'ACCOUNT_WORKER_BUSY' });
        this._assertCommittedRevision(accId, worker.accountRevision);
        // Reject cross-account publish using this borrowed worker
        const targetAccId = opts?.targetAccountId || opts?.accountId || opts?.account?.id;
        if (targetAccId && String(targetAccId) !== String(worker.accountId)) {
          throw Object.assign(
            new Error(`ACCOUNT_WORKER_MISMATCH: Cannot publish for account ${targetAccId} using worker for account ${worker.accountId}`),
            { code: 'ACCOUNT_WORKER_MISMATCH' }
          );
        }
        const task = Promise.resolve().then(() => {
          this._assertCommittedRevision(accId, worker.accountRevision);
          return worker.adapter.publish({ session: worker.session, ...opts });
        });
        publishing = task;
        try { return await task; } finally { if (publishing === task) publishing = null; }
      },
      retire: async () => {
        const draining = this.drain(accId); // fence before releasing a settled lease
        await lease.release();
        return draining;
      },
      release: async () => {
        if (released) return;
        released = true;
        // A caller timeout is not settlement of the underlying publish task.
        await publishing?.catch(() => {});
        worker.busy = false;
        worker.onLeaseReleased?.();
        worker.onLeaseReleased = null;
        if (worker.state === 'borrowed') {
          worker.state = 'idle';
        }
      }
    };

    return lease;
  }

  _scheduleCleanup(worker) {
    if (worker.cleanupTimer || this.workers.get(worker.accountId) !== worker) return;
    worker.cleanupTimer = setTimeout(() => {
      worker.cleanupTimer = null;
      // Failure remains owned/quarantined and drain schedules its next attempt.
      this.drain(worker.accountId).catch(() => {});
    }, this.cleanupRetryMs);
    worker.cleanupTimer.unref?.();
  }

  async drainOwnedVpn(expected) {
    const id = expected.accountId, w = this.workers.get(id);
    if (!w || this.draining.has(id) || this.pendingOpenTasks.has(id) || w.busy || w.state !== 'idle' ||
        w.session?.leaseId !== expected.leaseId || w.slot !== expected.slot || w.route?.bindingId !== expected.bindingId) {
      throw Object.assign(new Error('Original idle worker not proven'), {code:'VPN_RELEASE_OWNER_UNPROVEN'});
    }
    // Capture the object now, never look up another worker by account after awaiting.
    const job = this._drainWorker(w); this.draining.set(id,job);
    try { await job; return w.session.ownerReleaseAck === expected.leaseId ? expected.leaseId : null; }
    finally { if(this.draining.get(id)===job)this.draining.delete(id); }
  }
  async drain(accountId) {
    const accId = String(accountId);
    if (this.draining.has(accId)) return this.draining.get(accId);

    const pendingOpen = this.pendingOpenTasks.get(accId);
    const existingWorker = this.workers.get(accId);
    if (!existingWorker && !pendingOpen) return;

    const drainPromise = Promise.resolve().then(async () => {
      if (pendingOpen) {
        try {
          await pendingOpen;
        } catch {}
      }
      const worker = this.workers.get(accId);
      if (worker) {
        await this._drainWorker(worker);
      }
    }).finally(() => {
      if (this.draining.get(accId) === drainPromise) {
        this.draining.delete(accId);
      }
    });

    this.draining.set(accId, drainPromise);
    return drainPromise;
  }

  /**
   * Drain one idle (or in-flight opening) worker so out-of-band identity verification
   * can acquire a session slot without breaching the 5-session cap or duplicate-lease check.
   */
  async yieldIdleWorker({ preferredAccountId = null, preferredUserId = null, excludeAccountId = null } = {}) {
    if (this.closed) return false;
    const isIdle = (id, w) => Boolean(
      w && !w.busy && w.state !== 'borrowed' && w.state !== 'draining' && !this.draining.has(id)
    );
    const prefId = preferredAccountId != null ? String(preferredAccountId) : null;
    const prefUid = preferredUserId != null ? String(preferredUserId) : null;
    const exclId = excludeAccountId != null ? String(excludeAccountId) : null;

    if (prefId && prefId !== exclId) {
      const preferred = this.workers.get(prefId);
      if (isIdle(prefId, preferred) || (!preferred && this.pendingOpenTasks.has(prefId))) {
        await this.drain(prefId);
        return true;
      }
      if (this.draining.has(prefId)) {
        await Promise.allSettled([this.draining.get(prefId)]);
        return true;
      }
    }

    if (prefUid) {
      for (const [id, worker] of this.workers.entries()) {
        if (id === exclId) continue;
        if (String(worker?.userId || '') === prefUid && isIdle(id, worker)) {
          await this.drain(id);
          return true;
        }
      }
    }

    for (const [id, worker] of this.workers.entries()) {
      if (id === exclId) continue;
      if (isIdle(id, worker)) {
        await this.drain(id);
        return true;
      }
    }

    for (const id of this.pendingOpenTasks.keys()) {
      if (id === exclId || this.draining.has(id)) continue;
      await this.drain(id);
      return true;
    }

    if (this.draining.size > 0) {
      await Promise.allSettled(Array.from(this.draining.values()));
      return this.totalAllocated < this.maxWorkers;
    }

    return false;
  }

  async drainIdleWorkers() {
    this.fenceAdmission();
    const idleIds = [];
    for (const [id, worker] of this.workers.entries()) {
      if (worker && !worker.busy && worker.state !== 'borrowed' && worker.state !== 'draining' && !this.draining.has(id)) {
        idleIds.push(id);
      }
    }
    await Promise.allSettled(idleIds.map(id => this.drain(id)));
    return idleIds;
  }

  async drainAll({ timeoutMs } = {}) {
    this.fenceAdmission();
    const runDrain = (async () => {
      await Promise.allSettled(Array.from(this.pendingOpenTasks.values()));
      const drainTasks = Array.from(this.workers.keys()).map(id => this.drain(id));
      await Promise.all(drainTasks);
    })();
    if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
      return await runDrain;
    }
    let timer;
    try {
      return await Promise.race([
        runDrain,
        new Promise((_, reject) => {
          timer = setTimeout(() => {
            for (const worker of this.workers.values()) {
              if (worker?.busy) worker.quarantined = true;
              if (typeof worker?.adapter?.drainAll === 'function') {
                Promise.resolve(worker.adapter.drainAll({ timeoutMs: 1 })).catch(() => {});
              }
            }
            reject(Object.assign(new Error('Pool drain deadline exceeded'), {
              code: 'POOL_CLEANUP_PENDING',
              timedOut: true,
              activeWorkers: Array.from(this.workers.keys())
            }));
          }, Math.max(1, timeoutMs));
          timer.unref?.();
        })
      ]);
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  rearm({ drain = false, timeoutMs, signal = null } = {}) {
    if (signal?.aborted) {
      throw Object.assign(new Error('Pool rearm aborted'), { code: 'POOL_REARM_ABORTED' });
    }
    if (drain) {
      const closedBeforeDrain = this.closed;
      this.fenceAdmission();
      return this.drainAll({ timeoutMs }).then(() => {
        if (!closedBeforeDrain && this.closed) {
          throw Object.assign(new Error('Cannot rearm pool closed during drain'), { code: 'POOL_CLOSED' });
        }
        if (signal?.aborted) {
          throw Object.assign(new Error('Pool rearm aborted'), { code: 'POOL_REARM_ABORTED' });
        }
        return this.rearm({ drain: false, signal });
      });
    }
    if (this.workers.size > 0 || this.draining.size > 0 || this.pendingOpenTasks.size > 0) {
      throw Object.assign(
        new Error('Cannot rearm pool until all workers and pending tasks are fully drained'),
        { code: 'POOL_REARM_ACTIVE_SESSIONS' }
      );
    }
    this.fenced = false;
    this.closed = false;
    this.draining.clear();
    this.pendingOpenTasks.clear();
    this.preparations.clear();
    this.activeRunId = null;
    this.generation++;
    return true;
  }

  reopen(options) {
    return this.rearm(options);
  }

  async close({ timeoutMs } = {}) {
    this.fenced = true;
    this.closed = true;

    const budget = Number.isFinite(timeoutMs) ? Math.max(1, timeoutMs) : Math.max(30000, this.closeTimeoutMs);
    let timer;
    const cleanup = (async () => {
      await Promise.allSettled(Array.from(this.pendingOpenTasks.values()));
      const results = await Promise.allSettled(Array.from(this.workers.keys()).map(id => this.drain(id)));
      if (results.some(r => r.status === 'rejected') || this.workers.size || this.pendingOpenTasks.size) {
        throw Object.assign(new Error('Pool cleanup remains unverified'), { code: 'POOL_CLEANUP_PENDING' });
      }
    })();
    try {
      await Promise.race([cleanup, new Promise((_, reject) => {
        timer = setTimeout(() => reject(Object.assign(new Error('Pool cleanup deadline exceeded'), { code: 'POOL_CLEANUP_PENDING' })), budget);
        timer.unref?.();
      })]);
    } finally { clearTimeout(timer); }
  }
}

module.exports = {
  AccountWorkerPool,
  MAX_PROJECT_SESSIONS,
  classifyPreparationFailure
};

'use strict';

const { logStructured, sanitizeError, extractErrorCode } = require('./structuredLogger');

const SHUTDOWN_STATES = Object.freeze({
  RUNNING: 'RUNNING',
  QUIESCING: 'QUIESCING',
  DRAINING: 'DRAINING',
  FLUSHING: 'FLUSHING',
  CLOSED: 'CLOSED'
});

const DEFAULT_TIMEOUT_STOP_SEC = 90;
const DEFAULT_SAFETY_MARGIN_MS = 10_000;

function withBoundedTimeout(promise, ms, code = 'SHUTDOWN_TIMEOUT') {
  const budget = Math.max(1, Math.trunc(Number(ms) || 1));
  let timer = null;
  const timeoutPromise = new Promise((_, reject) => {
    timer = setTimeout(() => {
      reject(Object.assign(new Error(`Shutdown phase timed out after ${budget}ms`), { code }));
    }, budget);
    timer.unref?.();
  });
  return Promise.race([Promise.resolve().then(() => promise), timeoutPromise]).finally(() => {
    if (timer) clearTimeout(timer);
  });
}

async function drainStoreQueues(store, timeoutMs) {
  if (!store) return;
  if (typeof store.drain === 'function') {
    await withBoundedTimeout(store.drain({ timeoutMs }), timeoutMs, 'STORE_QUEUE_DRAIN_TIMEOUT');
    return;
  }
  const queues = [store._writeQueue, store._uiQueue, store.initPromise].filter(
    q => q && typeof q.then === 'function'
  );
  if (queues.length > 0) {
    await withBoundedTimeout(Promise.allSettled(queues), timeoutMs, 'STORE_QUEUE_DRAIN_TIMEOUT');
  }
}

class ShutdownStateMachine {
  constructor(options = {}) {
    this.timeoutStopSec = Number.isFinite(Number(options.timeoutStopSec)) && Number(options.timeoutStopSec) > 0
      ? Number(options.timeoutStopSec)
      : DEFAULT_TIMEOUT_STOP_SEC;
    const defaultTotalBudgetMs = Math.max(100, this.timeoutStopSec * 1000 - DEFAULT_SAFETY_MARGIN_MS);
    this.totalBudgetMs = Number.isFinite(Number(options.totalBudgetMs)) && Number(options.totalBudgetMs) > 0
      ? Math.min(Number(options.totalBudgetMs), Math.max(100, this.timeoutStopSec * 1000 - 1000))
      : defaultTotalBudgetMs;

    this.drainTimeoutMs = Number.isFinite(Number(options.drainTimeoutMs)) && Number(options.drainTimeoutMs) > 0
      ? Number(options.drainTimeoutMs)
      : Math.max(50, Math.min(60_000, Math.floor(this.totalBudgetMs * 0.70)));
    this.flushTimeoutMs = Number.isFinite(Number(options.flushTimeoutMs)) && Number(options.flushTimeoutMs) > 0
      ? Number(options.flushTimeoutMs)
      : Math.max(50, Math.min(15_000, Math.floor(this.totalBudgetMs * 0.20)));
    this.closeTimeoutMs = Number.isFinite(Number(options.closeTimeoutMs)) && Number(options.closeTimeoutMs) > 0
      ? Number(options.closeTimeoutMs)
      : Math.max(50, Math.min(8_000, Math.floor(this.totalBudgetMs * 0.10)));

    this.logger = options.logger || console;
    this.clock = typeof options.clock === 'function' ? options.clock : () => new Date();
    this.onStateChange = typeof options.onStateChange === 'function' ? options.onStateChange : null;

    // Resource hooks (injected cleanly, no circular imports)
    this.store = options.store || null;
    this.forensicLogger = options.forensicLogger || null;
    this.forensicOutboxPump = options.forensicOutboxPump || null;
    this.workerPool = options.workerPool || null;
    this.directXAdapter = options.directXAdapter || null;
    this.scheduler = options.scheduler || null;
    this.controlConsumer = options.controlConsumer || null;
    this.sessionGuardRegistry = options.sessionGuardRegistry || null;
    this.sessionGuard = options.sessionGuard || null;
    this.forensicMutexPool = options.forensicMutexPool || null;
    this.forensicMutex = options.forensicMutex || null;
    this.vpnSlots = options.vpnSlots || null;
    this.watchdog = options.watchdog || null;
    this.releaseLock = typeof options.releaseLock === 'function' ? options.releaseLock : null;

    this.onQuiesce = typeof options.onQuiesce === 'function' ? options.onQuiesce : null;
    this.onDrain = typeof options.onDrain === 'function' ? options.onDrain : null;
    this.onCommitSettlements = typeof options.onCommitSettlements === 'function' ? options.onCommitSettlements : null;
    this.onFlush = typeof options.onFlush === 'function' ? options.onFlush : null;
    this.onClose = typeof options.onClose === 'function' ? options.onClose : null;

    this.state = SHUTDOWN_STATES.RUNNING;
    this.statesVisited = [SHUTDOWN_STATES.RUNNING];
    this.reason = null;
    this.startedAt = null;
    this.closedAt = null;
    this._shutdownPromise = null;
    this._activeTasks = new Set();
    this._inFlightDispatches = new Map();
    this._idleLeases = new Set();
  }

  isStopping() {
    return this.state !== SHUTDOWN_STATES.RUNNING;
  }

  isClosed() {
    return this.state === SHUTDOWN_STATES.CLOSED;
  }

  canClaim() {
    return this.state === SHUTDOWN_STATES.RUNNING;
  }

  canAcceptCommands() {
    return this.state === SHUTDOWN_STATES.RUNNING;
  }

  trackTask(promise) {
    if (!promise || typeof promise.then !== 'function') return promise;
    const tracked = Promise.resolve(promise);
    this._activeTasks.add(tracked);
    tracked.finally(() => { this._activeTasks.delete(tracked); }).catch(() => {});
    return tracked;
  }

  registerInFlightDispatch(info = {}) {
    const id = info.id || `${info.itemId || 'item'}:${info.attemptToken || Date.now()}:${this._inFlightDispatches.size + 1}`;
    const entry = {
      id,
      itemId: info.itemId || null,
      accountId: info.accountId || null,
      attemptToken: info.attemptToken || null,
      postDispatch: Boolean(info.postDispatch),
      markPostDispatch: () => { entry.postDispatch = true; },
      settled: false,
      markSettled: () => { entry.settled = true; }
    };
    this._inFlightDispatches.set(id, entry);
    return {
      entry,
      markPostDispatch: () => { entry.postDispatch = true; },
      release: () => {
        entry.settled = true;
        this._inFlightDispatches.delete(id);
      }
    };
  }

  registerIdleLease(lease) {
    if (!lease) return () => {};
    this._idleLeases.add(lease);
    return () => { this._idleLeases.delete(lease); };
  }

  _transition(nextState, context = {}) {
    const prevState = this.state;
    if (prevState === nextState) return;
    this.state = nextState;
    this.statesVisited.push(nextState);
    logStructured(this.logger, {
      level: 'info',
      component: 'shutdown_state_machine',
      event: 'shutdown_state_transition',
      fromState: prevState,
      toState: nextState,
      reason: this.reason,
      ...context
    });
    if (this.onStateChange) {
      try { this.onStateChange(nextState, prevState, { reason: this.reason, ...context }); } catch {}
    }
  }

  async _quarantineTimedOutPostDispatches(timedOutItems, reason) {
    if (!this.store || typeof this.store.update !== 'function' || this.store.closed) return 0;
    if (!timedOutItems || timedOutItems.length === 0) return 0;
    const atIso = new Date(this.clock()).toISOString();
    const targetIds = new Set(timedOutItems.map(entry => entry.itemId).filter(Boolean));
    const targetTokens = new Set(timedOutItems.map(entry => entry.attemptToken).filter(Boolean));
    const targetAccounts = new Set(timedOutItems.map(entry => entry.accountId).filter(Boolean));
    let quarantinedCount = 0;

    await this.store.update(s => {
      for (const item of s.items || []) {
        if (!item) continue;
        const matchesId = item.id && targetIds.has(item.id);
        const matchesToken = item.attempt?.token && targetTokens.has(item.attempt.token);
        const matchesAccount = (item.state === 'processing' || item.state === 'dispatch_started') &&
          (item.attempt?.phase === 'dispatching' || item.dispatchStartedAt || item.dispatchFence) &&
          (item.attempt?.accountId || item.accountId) &&
          targetAccounts.has(item.attempt?.accountId || item.accountId);
        if (!matchesId && !matchesToken && !matchesAccount) continue;
        if (!['processing', 'dispatch_started'].includes(item.state)) continue;

        if (item.attempt) {
          const archived = {
            ...structuredClone(item.attempt),
            failedAt: atIso,
            outcomeState: 'ambiguous',
            reason
          };
          item.archivedAttempt = archived;
          item.archivedAttempts = [...(Array.isArray(item.archivedAttempts) ? item.archivedAttempts : []), archived].slice(-10);
        }
        item.state = 'ambiguous';
        item.outcome = 'ambiguous';
        item.requeueApproved = false;
        item.reason = reason;
        item.result = { ...(item.result || {}), reason };
        item.completedAt = atIso;
        delete item.attempt;
        delete item.claimedAt;
        quarantinedCount++;
      }
      if (s.posting) s.posting.publishingAt = null;
      return s;
    });
    return quarantinedCount;
  }

  shutdown({ reason = 'shutdown_requested', signal = null } = {}) {
    if (this._shutdownPromise) return this._shutdownPromise;

    this.reason = reason || signal || 'shutdown_requested';
    this.startedAt = Date.now();
    const errors = [];
    const quarantined = [];
    let drainTimedOut = false;
    let ambiguousQuarantinedCount = 0;

    // Synchronous transition RUNNING -> QUIESCING before any await so new claims
    // and scheduler starts are immediately fenced on the exact signal tick.
    this._transition(SHUTDOWN_STATES.QUIESCING, { signal: signal || null });

    this._shutdownPromise = (async () => {
      const recordErr = (phase, operation, err) => {
        const entry = {
          phase,
          operation,
          code: extractErrorCode(err) || 'SHUTDOWN_ERROR',
          message: sanitizeError(err)
        };
        errors.push(entry);
        logStructured(this.logger, {
          level: 'warn',
          component: 'shutdown_state_machine',
          event: 'shutdown_phase_error',
          phase,
          operation,
          result: 'failed',
          errorCode: entry.code,
          sanitizedError: entry.message
        });
      };

      const overallDeadline = this.startedAt + this.totalBudgetMs;
      const remainingTotal = () => Math.max(10, overallDeadline - Date.now());

      // ---------------- Phase 1: QUIESCING ----------------
      const schedStopPromise = (() => {
        try {
          return this.scheduler?.stop?.() || null;
        } catch (err) {
          recordErr(SHUTDOWN_STATES.QUIESCING, 'scheduler.stop', err);
          return null;
        }
      })();
      try {
        this.workerPool?.fenceAdmission?.();
      } catch (err) {
        recordErr(SHUTDOWN_STATES.QUIESCING, 'workerPool.fenceAdmission', err);
      }
      if (this.onQuiesce) {
        try {
          await withBoundedTimeout(
            this.onQuiesce({ reason: this.reason, signal }),
            Math.min(this.closeTimeoutMs, remainingTotal()),
            'QUIESCE_TIMEOUT'
          );
        } catch (err) {
          recordErr(SHUTDOWN_STATES.QUIESCING, 'onQuiesce', err);
        }
      }

      // ---------------- Phase 2: DRAINING ----------------
      this._transition(SHUTDOWN_STATES.DRAINING);
      // Reserve margin for FLUSHING + CLOSED inside totalBudgetMs.
      const flushReserveMs = Math.min(
        this.flushTimeoutMs + this.closeTimeoutMs,
        Math.floor(this.totalBudgetMs * 0.4)
      );
      const drainBudgetMs = Math.max(
        20,
        Math.min(this.drainTimeoutMs, Math.max(20, remainingTotal() - flushReserveMs))
      );

      try {
        const drainPromises = [];
        if (schedStopPromise && typeof schedStopPromise.then === 'function') {
          drainPromises.push(schedStopPromise);
        }
        if (this._activeTasks.size > 0) {
          drainPromises.push(Promise.allSettled([...this._activeTasks]));
        }
        if (typeof this.directXAdapter?.drainAll === 'function') {
          drainPromises.push(
            Promise.resolve(this.directXAdapter.drainAll({ timeoutMs: drainBudgetMs })).then(res => {
              if (res?.timedOut && Array.isArray(res.quarantined)) {
                drainTimedOut = true;
                for (const q of res.quarantined) quarantined.push(q);
              }
            })
          );
        }
        if (typeof this.workerPool?.drainAll === 'function') {
          drainPromises.push(
            Promise.resolve(this.workerPool.drainAll({ timeoutMs: drainBudgetMs })).catch(err => {
              if (err?.code === 'POOL_CLEANUP_PENDING' || err?.timedOut) {
                drainTimedOut = true;
              }
              throw err;
            })
          );
        }
        if (this.onDrain) {
          drainPromises.push(Promise.resolve(this.onDrain({ timeoutMs: drainBudgetMs })));
        }
        if (drainPromises.length > 0) {
          await withBoundedTimeout(Promise.all(drainPromises), drainBudgetMs, 'DRAIN_TIMEOUT');
        }
      } catch (err) {
        drainTimedOut = true;
        recordErr(SHUTDOWN_STATES.DRAINING, 'drainAll', err);
      }

      // Any still-unsettled post-dispatch work registered with the state machine is
      // ambiguous and must NEVER be retried or auto-requeued.
      for (const entry of this._inFlightDispatches.values()) {
        if (!entry.settled && entry.postDispatch) {
          drainTimedOut = true;
          quarantined.push({
            itemId: entry.itemId,
            accountId: entry.accountId,
            attemptToken: entry.attemptToken,
            postDispatch: true,
            requeueApproved: false,
            reason: 'shutdown_drain_timeout'
          });
        }
      }

      // ---------------- Phase 3: FLUSHING ----------------
      this._transition(SHUTDOWN_STATES.FLUSHING, { drainTimedOut, quarantinedCount: quarantined.length });
      const flushBudgetMs = Math.max(20, Math.min(this.flushTimeoutMs, remainingTotal()));

      // 3a. Commit pending settlements
      if (this.onCommitSettlements) {
        try {
          await withBoundedTimeout(this.trackTask(this.onCommitSettlements()), flushBudgetMs, 'COMMIT_SETTLEMENTS_TIMEOUT');
        } catch (err) {
          recordErr(SHUTDOWN_STATES.FLUSHING, 'onCommitSettlements', err);
        }
      }

      // 3b. Mark unverified post-dispatch timeouts ambiguous with requeueApproved=false
      if (quarantined.length > 0) {
        try {
          ambiguousQuarantinedCount = await withBoundedTimeout(
            this._quarantineTimedOutPostDispatches(quarantined, 'shutdown_drain_timeout'),
            Math.max(20, Math.min(flushBudgetMs, remainingTotal())),
            'QUARANTINE_TIMEOUT'
          );
        } catch (err) {
          recordErr(SHUTDOWN_STATES.FLUSHING, 'quarantineTimedOutPostDispatches', err);
        }
      }

      // 3c. Drain PgStore _writeQueue / _uiQueue BEFORE forensic flush & pool close
      if (this.store && !this.store.closed) {
        try {
          await drainStoreQueues(this.store, Math.max(20, Math.min(flushBudgetMs, remainingTotal())));
        } catch (err) {
          recordErr(SHUTDOWN_STATES.FLUSHING, 'store.drain', err);
        }
      }

      // 3d. Flush forensicLogger while store is still open
      let finalFlushActive = false;
      if (typeof this.forensicLogger?.flushOutbox === 'function') {
        try {
          const producersSettled = Promise.allSettled([...this._activeTasks]);
          const finalFlush = this.forensicOutboxPump ? this.forensicOutboxPump.close(producersSettled)
            : producersSettled.then(() => this.forensicLogger.flushOutbox());
          finalFlushActive = true;
          await withBoundedTimeout(
            Promise.resolve(finalFlush).finally(() => { finalFlushActive = false; }),
            Math.max(20, Math.min(flushBudgetMs, remainingTotal())),
            'FORENSIC_FLUSH_TIMEOUT'
          );
        } catch (err) {
          recordErr(SHUTDOWN_STATES.FLUSHING, 'forensicLogger.flushOutbox', err);
        }
      }

      if (this.onFlush) {
        try {
          await withBoundedTimeout(
            this.onFlush({ timeoutMs: flushBudgetMs }),
            Math.max(20, Math.min(flushBudgetMs, remainingTotal())),
            'ON_FLUSH_TIMEOUT'
          );
        } catch (err) {
          recordErr(SHUTDOWN_STATES.FLUSHING, 'onFlush', err);
        }
      }

      // 3e. Stop control commands consumer
      if (typeof this.controlConsumer?.stop === 'function') {
        try {
          await withBoundedTimeout(
            this.controlConsumer.stop({ timeoutMs: Math.max(20, Math.min(this.closeTimeoutMs, remainingTotal())) }),
            Math.max(20, Math.min(this.closeTimeoutMs, remainingTotal())),
            'CONTROL_CONSUMER_STOP_TIMEOUT'
          );
        } catch (err) {
          recordErr(SHUTDOWN_STATES.FLUSHING, 'controlConsumer.stop', err);
        }
      }

      // 3f. Release ONLY safe idle leases / close pool & adapter cleanly
      for (const lease of Array.from(this._idleLeases)) {
        try {
          const isIdle = lease && !lease.busy && !lease.postDispatch && !lease.activeRequest;
          if (isIdle && typeof lease.release === 'function') {
            await withBoundedTimeout(lease.release(), Math.max(20, Math.min(this.closeTimeoutMs, remainingTotal())), 'IDLE_LEASE_RELEASE_TIMEOUT');
            this._idleLeases.delete(lease);
          }
        } catch (err) {
          recordErr(SHUTDOWN_STATES.FLUSHING, 'idleLease.release', err);
        }
      }

      if (typeof this.workerPool?.close === 'function') {
        try {
          await withBoundedTimeout(
            this.workerPool.close({ timeoutMs: Math.max(20, Math.min(this.closeTimeoutMs, remainingTotal())) }),
            Math.max(20, Math.min(this.closeTimeoutMs, remainingTotal())),
            'WORKER_POOL_CLOSE_TIMEOUT'
          );
        } catch (err) {
          recordErr(SHUTDOWN_STATES.FLUSHING, 'workerPool.close', err);
        }
      }

      if (typeof this.directXAdapter?.close === 'function') {
        try {
          await withBoundedTimeout(
            this.directXAdapter.close({ timeoutMs: Math.max(20, Math.min(this.closeTimeoutMs, remainingTotal())) }),
            Math.max(20, Math.min(this.closeTimeoutMs, remainingTotal())),
            'DIRECT_X_CLOSE_TIMEOUT'
          );
        } catch (err) {
          recordErr(SHUTDOWN_STATES.FLUSHING, 'directXAdapter.close', err);
        }
      }

      // A deadline does not cancel an async file writer. Preserve its store,
      // PG admission pool and singleton inode until the process is terminated.
      // Closing underneath it would permit a late ACK/write by a stale owner.
      const forensicIoActive = finalFlushActive || Boolean(this.forensicOutboxPump?.status?.().active);
      const retainedResources = forensicIoActive ? ['forensicMutex', 'store', 'processLock'] : [];

      // 3g. Close sessionGuard registry & forensicMutex pool
      if (typeof this.sessionGuardRegistry?.close === 'function') {
        try {
          await withBoundedTimeout(
            this.sessionGuardRegistry.close(),
            Math.max(20, Math.min(this.closeTimeoutMs, remainingTotal())),
            'SESSION_GUARD_CLOSE_TIMEOUT'
          );
        } catch (err) {
          recordErr(SHUTDOWN_STATES.FLUSHING, 'sessionGuardRegistry.close', err);
        }
      }
      try {
        const sg = this.sessionGuard || require('./sessionGuard');
        if (typeof sg.closeDefaultRegistry === 'function') {
          await withBoundedTimeout(
            sg.closeDefaultRegistry(),
            Math.max(20, Math.min(this.closeTimeoutMs, remainingTotal())),
            'SESSION_GUARD_DEFAULT_CLOSE_TIMEOUT'
          );
        } else if (typeof sg.getRegistry === 'function' && this.sessionGuard) {
          const reg = sg.getRegistry();
          if (reg && typeof reg.close === 'function') {
            await withBoundedTimeout(
              reg.close(),
              Math.max(20, Math.min(this.closeTimeoutMs, remainingTotal())),
              'SESSION_GUARD_REGISTRY_CLOSE_TIMEOUT'
            );
          }
        }
      } catch (err) {
        recordErr(SHUTDOWN_STATES.FLUSHING, 'sessionGuard.closeDefaultRegistry', err);
      }

      if (!forensicIoActive && typeof this.forensicMutexPool?.end === 'function') {
        try {
          await withBoundedTimeout(
            this.forensicMutexPool.end(),
            Math.max(20, Math.min(this.closeTimeoutMs, remainingTotal())),
            'FORENSIC_MUTEX_POOL_END_TIMEOUT'
          );
        } catch (err) {
          recordErr(SHUTDOWN_STATES.FLUSHING, 'forensicMutexPool.end', err);
        }
      }
      try {
        const fm = this.forensicMutex || require('./forensicMutex');
        if (!forensicIoActive && typeof fm.closeDefaultPool === 'function') {
          await withBoundedTimeout(
            fm.closeDefaultPool(),
            Math.max(20, Math.min(this.closeTimeoutMs, remainingTotal())),
            'FORENSIC_MUTEX_DEFAULT_CLOSE_TIMEOUT'
          );
        } else if (!forensicIoActive && typeof fm.getDefaultPool === 'function' && this.forensicMutex) {
          const pool = fm.getDefaultPool();
          if (pool && typeof pool.end === 'function') {
            await withBoundedTimeout(
              pool.end(),
              Math.max(20, Math.min(this.closeTimeoutMs, remainingTotal())),
              'FORENSIC_MUTEX_GET_POOL_CLOSE_TIMEOUT'
            );
          }
        }
      } catch (err) {
        recordErr(SHUTDOWN_STATES.FLUSHING, 'forensicMutex.closeDefaultPool', err);
      }

      // 3h. Close store (draining any remaining queued writes cleanly)
      if (!forensicIoActive && typeof this.store?.close === 'function') {
        try {
          await withBoundedTimeout(
            this.store.close({ timeoutMs: Math.max(20, Math.min(this.closeTimeoutMs, remainingTotal())) }),
            Math.max(20, Math.min(this.closeTimeoutMs, remainingTotal())),
            'STORE_CLOSE_TIMEOUT'
          );
        } catch (err) {
          recordErr(SHUTDOWN_STATES.FLUSHING, 'store.close', err);
        }
      }

      // 3i. Close watchdog, vpnSlots, custom resources, and release process lock
      if (typeof this.watchdog?.close === 'function') {
        try {
          await withBoundedTimeout(this.watchdog.close(), Math.max(20, Math.min(this.closeTimeoutMs, remainingTotal())), 'WATCHDOG_CLOSE_TIMEOUT');
        } catch (err) {
          recordErr(SHUTDOWN_STATES.FLUSHING, 'watchdog.close', err);
        }
      }
      if (typeof this.vpnSlots?.close === 'function') {
        try {
          await withBoundedTimeout(this.vpnSlots.close(), Math.max(20, Math.min(this.closeTimeoutMs, remainingTotal())), 'VPN_SLOTS_CLOSE_TIMEOUT');
        } catch (err) {
          recordErr(SHUTDOWN_STATES.FLUSHING, 'vpnSlots.close', err);
        }
      }
      if (this.onClose) {
        try {
          await withBoundedTimeout(this.onClose(), Math.max(20, Math.min(this.closeTimeoutMs, remainingTotal())), 'ON_CLOSE_TIMEOUT');
        } catch (err) {
          recordErr(SHUTDOWN_STATES.FLUSHING, 'onClose', err);
        }
      }
      if (!forensicIoActive && this.releaseLock) {
        try {
          await withBoundedTimeout(this.releaseLock(), Math.max(20, Math.min(this.closeTimeoutMs, remainingTotal())), 'LOCK_RELEASE_TIMEOUT');
        } catch (err) {
          recordErr(SHUTDOWN_STATES.FLUSHING, 'releaseLock', err);
        }
      }

      // ---------------- Phase 4: CLOSED ----------------
      this.closedAt = Date.now();
      this._transition(SHUTDOWN_STATES.CLOSED, {
        durationMs: this.closedAt - this.startedAt,
        drainTimedOut,
        ambiguousQuarantinedCount,
        errorCount: errors.length
      });

      return {
        state: this.state,
        reason: this.reason,
        statesVisited: [...this.statesVisited],
        durationMs: this.closedAt - this.startedAt,
        drainTimedOut,
        quarantined,
        ambiguousQuarantinedCount,
        ...(retainedResources.length ? { retainedResources } : {}),
        errors
      };
    })();

    return this._shutdownPromise;
  }
}

function createShutdownStateMachine(options = {}) {
  return new ShutdownStateMachine(options);
}

module.exports = {
  SHUTDOWN_STATES,
  ShutdownStateMachine,
  createShutdownStateMachine,
  DEFAULT_TIMEOUT_STOP_SEC,
  DEFAULT_SAFETY_MARGIN_MS
};

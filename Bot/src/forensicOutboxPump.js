'use strict';
const { logStructured, extractErrorCode } = require('./structuredLogger');

// Owns only post-COMMIT delivery. Never calls a publisher or mutates quota.
class ForensicOutboxPump {
  constructor({ forensicLogger, logger, retryMinMs = 1000, retryMaxMs = 30000 } = {}) {
    this.forensicLogger = forensicLogger;
    this.logger = logger;
    this.retryMinMs = Math.max(10, Number(retryMinMs) || 1000);
    this.retryMaxMs = Math.max(this.retryMinMs, Number(retryMaxMs) || 30000);
    this._delayMs = this.retryMinMs;
    this._inflight = null;
    this._timer = null;
    this._again = false;
    this._closed = false;
    this._closePromise = null;
    this._closeSettled = false;
    this._lastErrorCode = null;
    this._lastResult = null;
    this._lastQuarantinedCount = 0;
  }

  _schedule(ms) {
    if (this._closed || this._timer) return;
    this._timer = setTimeout(() => { this._timer = null; void this.kick(); }, ms);
    this._timer.unref?.();
  }

  kick() {
    if (this._closed) return Promise.resolve({ closed: true });
    if (this._inflight) { this._again = true; return this._inflight; }
    if (this._timer) return Promise.resolve({ deferred: true });
    this._again = false;
    let retry = false;
    this._inflight = Promise.resolve().then(async () => {
      try {
        const result = await this.forensicLogger?.flushOutbox?.() || { flushed: 0 };
        this._lastResult = result;
        this._lastErrorCode = null;
        const remaining = Math.max(0, Number(result.remaining || 0));
        const quarantined = Math.max(0, Number(result.quarantined || 0));
        if (quarantined !== this._lastQuarantinedCount) {
          this._lastQuarantinedCount = quarantined;
          if (quarantined > 0) {
            logStructured(this.logger, {
              level: 'warn',
              component: 'forensic_outbox_pump',
              event: 'forensic_outbox_quarantined',
              quarantinedCount: quarantined,
              remainingCount: remaining
            });
          } else {
            logStructured(this.logger, {
              level: 'info',
              component: 'forensic_outbox_pump',
              event: 'forensic_outbox_quarantine_cleared',
              quarantinedCount: 0
            });
          }
        }
        // Only schedule backoff retries when deliverable rows remain; never spin on static quarantined rows.
        retry = remaining > 0;
        if (!retry) this._delayMs = this.retryMinMs;
        return result;
      } catch (err) {
        retry = true;
        this._lastErrorCode = extractErrorCode(err) || 'FORENSIC_FLUSH_FAILED';
        // Do not serialize error messages or raw outbox records here.
        logStructured(this.logger, { level: 'warn', component: 'forensic_outbox_pump', event: 'forensic_flush_retry', errorCode: this._lastErrorCode, retryAfterMs: this._delayMs });
        return { flushed: 0, failed: true, errorCode: this._lastErrorCode };
      }
    }).finally(() => {
      this._inflight = null;
      if (retry || this._again) {
        this._schedule(retry ? this._delayMs : 0);
        if (retry) this._delayMs = Math.min(this.retryMaxMs, this._delayMs * 2);
      }
    });
    return this._inflight;
  }

  close(producersSettled) {
    if (this._closePromise) return this._closePromise;
    this._closed = true;
    if (this._timer) { clearTimeout(this._timer); this._timer = null; }
    this._closePromise = (async () => {
      await this._inflight;
      // A bounded join may have timed out. Its producers still own their writes.
      await producersSettled;
      this._lastResult = await this.forensicLogger?.flushOutbox?.() || { flushed: 0 };
      return this._lastResult;
    })().finally(() => { this._closeSettled = true; });
    return this._closePromise;
  }

  status() {
    return { closed: this._closed, active: Boolean(this._inflight || (this._closePromise && !this._closeSettled)), retryScheduled: Boolean(this._timer), lastErrorCode: this._lastErrorCode, lastResult: this._lastResult, quarantinedCount: this._lastQuarantinedCount };
  }
}
module.exports = { ForensicOutboxPump };

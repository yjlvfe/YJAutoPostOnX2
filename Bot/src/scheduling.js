'use strict';

const RIYADH = 'Asia/Riyadh';
function riyadhDateParts(date = new Date()) {
  const d = date instanceof Date ? date : new Date(date ?? Date.now());
  const validDate = isNaN(d.getTime()) ? new Date() : d;
  const parts = new Intl.DateTimeFormat('en-CA', { timeZone: RIYADH, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' }).formatToParts(validDate);
  return Object.fromEntries(parts.filter(p => p.type !== 'literal').map(p => [p.type, Number(p.value)]));
}
function isDue({ hour = 9, minute = 0 } = {}, date = new Date()) {
  const p = riyadhDateParts(date); return p.hour === hour && p.minute === minute;
}
function nextRiyadhDaily({ hour = 9, minute = 0 } = {}, now = new Date()) {
  const p = riyadhDateParts(now);
  const today = Date.UTC(p.year, p.month - 1, p.day, hour, minute) - 3 * 60 * 60 * 1000;
  const current = now.getTime();
  return new Date(today > current ? today : today + 86400000);
}
// Preserve the existing policy: one scheduled start per Riyadh day, only in
// the configured minute. Downtime does not authorize an overdue catch-up run.
function scheduleOccurrence(settings = {}, now = new Date()) {
  const schedule = settings?.schedule;
  if (!schedule?.enabled || !isDue(schedule, now)) return null;
  const p = riyadhDateParts(now);
  const day = `${p.year}-${String(p.month).padStart(2, '0')}-${String(p.day).padStart(2, '0')}`;
  return { day, hour: schedule.hour, minute: schedule.minute, revision: settings.scheduleRevision || 0 };
}
function sameOccurrence(a, b) {
  return Boolean(a && b && a.day === b.day && a.hour === b.hour && a.minute === b.minute && a.revision === b.revision);
}

function matchesScheduleOccurrence(settings = {}, expectedOccurrence = null) {
  if (!expectedOccurrence) return false;
  const schedule = settings?.schedule;
  if (!schedule?.enabled) return false;
  const expectedHour = Number(expectedOccurrence.hour);
  const expectedMinute = Number(expectedOccurrence.minute);
  const actualHour = Number(schedule.hour ?? 9);
  const actualMinute = Number(schedule.minute ?? 0);
  if (!Number.isSafeInteger(expectedHour) || !Number.isSafeInteger(expectedMinute)) return false;
  if (actualHour !== expectedHour || actualMinute !== expectedMinute) return false;
  return (settings.scheduleRevision || 0) === (expectedOccurrence.revision || 0);
}
const TRANSIENT_SCHEDULER_CODES = new Set([
  '55P03', '57P01', '57P02', '57P03', '40001', '40P01', '25P03', '53300',
  'ETIMEDOUT', 'ECONNRESET', 'ECONNREFUSED', 'EPIPE', 'EAI_AGAIN', 'ENOTFOUND'
]);

function isTransientSchedulerError(err) {
  if (!err || typeof err !== 'object') return false;
  const code = String(err.code || '').trim().toUpperCase();
  const message = String(err.message || '');
  if (TRANSIENT_SCHEDULER_CODES.has(code) || /^08[0-9A-Z]{3}$/.test(code)) return true;
  // SQLSTATE 57014 also represents explicit operator cancel; only retry identifiable statement timeouts.
  if (code === '57014') return /\bstatement timeout\b/i.test(message);
  return /connection terminated due to connection timeout|client has encountered a connection error|canceling statement due to (?:statement|lock) timeout|terminating connection|connection.*terminated|deadlock|serialization failure|econnreset|etimedout/i.test(message);
}

function createPublicationScheduler({
  settings,
  start,
  clock = () => new Date(),
  onError = () => {},
  canRetry = null,
  retryStartOnError = true,
  maxTransientRetries = 2,
  graceWindowMs = 180_000,
  retryDelayMs = 5_000,
  setIntervalFn = setInterval,
  clearIntervalFn = clearInterval
} = {}) {
  const maxAttempts = 1 + Math.max(0, Number.isFinite(Number(maxTransientRetries)) ? Math.floor(Number(maxTransientRetries)) : 2);
  const effectiveGraceMs = Math.max(0, Number.isFinite(Number(graceWindowMs)) ? Number(graceWindowMs) : 180_000);
  const effectiveRetryDelayMs = Math.max(0, Number.isFinite(Number(retryDelayMs)) ? Number(retryDelayMs) : 5_000);
  let stopped = false, task = null, attempted = null, pendingRetry = null, pendingSettingsRetry = null, lastKnownSettings = null;

  const tick = () => {
    if (stopped) return Promise.resolve();
    if (task) return task;
    const work = Promise.resolve().then(async () => {
      const tickStartDate = clock();
      const tickStartMs = tickStartDate.getTime();

      if (pendingSettingsRetry) {
        if (tickStartMs >= pendingSettingsRetry.deadlineMs || pendingSettingsRetry.attempts >= maxAttempts) {
          pendingSettingsRetry = null;
        } else if (tickStartMs < pendingSettingsRetry.nextRetryAtMs) {
          return;
        }
      }

      let current;
      try {
        current = await settings.get();
        if (current && typeof current === 'object') {
          lastKnownSettings = structuredClone(current);
        }
      } catch (settingsErr) {
        try { onError(settingsErr); } catch {}
        const failNowMs = clock().getTime();
        if (stopped || !isTransientSchedulerError(settingsErr)) {
          pendingSettingsRetry = null;
          if (pendingRetry && !isTransientSchedulerError(settingsErr)) {
            attempted = pendingRetry.key;
            pendingRetry = null;
          }
          return;
        }
        if (pendingRetry) {
          if (pendingRetry.attempts < maxAttempts && failNowMs < pendingRetry.deadlineMs) {
            pendingRetry.attempts += 1;
            pendingRetry.nextRetryAtMs = failNowMs + effectiveRetryDelayMs;
          } else {
            attempted = pendingRetry.key;
            pendingRetry = null;
          }
          return;
        }
        if (pendingSettingsRetry) {
          if (pendingSettingsRetry.attempts < maxAttempts && failNowMs < pendingSettingsRetry.deadlineMs) {
            pendingSettingsRetry.attempts += 1;
            pendingSettingsRetry.nextRetryAtMs = failNowMs + effectiveRetryDelayMs;
          } else {
            pendingSettingsRetry = null;
          }
          return;
        }
        const deadlineMs = tickStartMs + effectiveGraceMs;
        const fallbackOccurrence = lastKnownSettings ? scheduleOccurrence(lastKnownSettings, tickStartDate) : null;
        if (fallbackOccurrence) {
          const fallbackKey = JSON.stringify(fallbackOccurrence);
          if (fallbackKey !== attempted && 1 < maxAttempts && failNowMs < deadlineMs) {
            pendingRetry = {
              occurrence: fallbackOccurrence,
              key: fallbackKey,
              attempts: 1,
              deadlineMs,
              nextRetryAtMs: failNowMs + effectiveRetryDelayMs
            };
          }
        } else if (1 < maxAttempts && failNowMs < deadlineMs) {
          // Cold settings failure spanning a potential due minute (e.g. 05:00:59 -> 05:01:02):
          // preserve the tick-start minute within the bounded grace window without overdue cold-boot catch-up.
          pendingSettingsRetry = {
            dueDate: tickStartDate,
            attempts: 1,
            deadlineMs,
            nextRetryAtMs: failNowMs + effectiveRetryDelayMs
          };
        }
        return;
      }

      if (stopped) return;
      const nowDate = clock();
      const nowMs = nowDate.getTime();
      let occurrence = null;
      let key = null;
      let attemptNumber = 1;
      let deadlineMs = nowMs + effectiveGraceMs;
      let needsCanRetryCheck = false;

      if (pendingRetry) {
        if (!matchesScheduleOccurrence(current, pendingRetry.occurrence)) {
          pendingRetry = null;
        } else if (nowMs >= pendingRetry.deadlineMs || pendingRetry.attempts >= maxAttempts) {
          attempted = pendingRetry.key;
          pendingRetry = null;
        } else if (nowMs < pendingRetry.nextRetryAtMs) {
          return;
        } else {
          needsCanRetryCheck = true;
          occurrence = pendingRetry.occurrence;
          key = pendingRetry.key;
          attemptNumber = pendingRetry.attempts + 1;
          deadlineMs = pendingRetry.deadlineMs;
        }
      }

      if (!occurrence && pendingSettingsRetry) {
        const retryState = pendingSettingsRetry;
        pendingSettingsRetry = null;
        if (nowMs < retryState.deadlineMs && retryState.attempts < maxAttempts) {
          const recovered = scheduleOccurrence(current, retryState.dueDate);
          if (recovered) {
            const recoveredKey = JSON.stringify(recovered);
            if (recoveredKey !== attempted) {
              occurrence = recovered;
              key = recoveredKey;
              attemptNumber = retryState.attempts + 1;
              deadlineMs = retryState.deadlineMs;
              needsCanRetryCheck = true;
            }
          }
        }
      }

      if (!occurrence) {
        occurrence = scheduleOccurrence(current, nowDate);
        let crossedDueMinute = false;
        if (!occurrence && nowMs < tickStartMs + effectiveGraceMs) {
          const startOccurrence = scheduleOccurrence(current, tickStartDate);
          if (startOccurrence) {
            occurrence = startOccurrence;
            crossedDueMinute = true;
          }
        }
        if (!occurrence) return;
        key = JSON.stringify(occurrence);
        if (key === attempted) return;
        deadlineMs = (crossedDueMinute ? tickStartMs : nowMs) + effectiveGraceMs;
        if (crossedDueMinute) needsCanRetryCheck = true;
      }

      if (needsCanRetryCheck && typeof canRetry === 'function') {
        let allowed = false;
        try {
          allowed = Boolean(await canRetry(occurrence));
        } catch (checkErr) {
          try { onError(checkErr); } catch {}
          const failNowMs = clock().getTime();
          if (isTransientSchedulerError(checkErr) && attemptNumber < maxAttempts && failNowMs < deadlineMs) {
            pendingRetry = {
              occurrence,
              key,
              attempts: attemptNumber,
              deadlineMs,
              nextRetryAtMs: failNowMs + effectiveRetryDelayMs
            };
            return;
          }
          attempted = key;
          pendingRetry = null;
          return;
        }
        if (stopped) return;
        if (!allowed) {
          attempted = key;
          pendingRetry = null;
          return;
        }
      }

      try {
        await start(occurrence);
        // Any normal return (started or business-rejected) settles this occurrence.
        attempted = key;
        pendingRetry = null;
        pendingSettingsRetry = null;
      } catch (error) {
        try { onError(error); } catch {}
        const failNowMs = clock().getTime();
        if (!stopped && retryStartOnError && isTransientSchedulerError(error) && attemptNumber < maxAttempts && failNowMs < deadlineMs) {
          pendingRetry = {
            occurrence,
            key,
            attempts: attemptNumber,
            deadlineMs,
            nextRetryAtMs: failNowMs + effectiveRetryDelayMs
          };
        } else {
          attempted = key;
          pendingRetry = null;
        }
      }
    }).catch(error => { try { onError(error); } catch {} });
    task = work;
    work.finally(() => { if (task === work) task = null; });
    return work;
  };
  const timer = setIntervalFn(tick, 1000); timer?.unref?.();
  return { tick, stop: () => { stopped = true; clearIntervalFn(timer); return task || Promise.resolve(); } };
}
module.exports = { RIYADH, riyadhDateParts, isDue, nextRiyadhDaily, scheduleOccurrence, sameOccurrence, matchesScheduleOccurrence, isTransientSchedulerError, createPublicationScheduler };

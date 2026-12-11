'use strict';

async function projectStatus({ cycle, queue, account, vpn, vpnSlots, lock, health, snapshot = null, vpnHealthTimeoutMs = null } = {}) {
  const cycleState = snapshot?.cycle || (cycle ? await cycle.get() : { state: 'stopped' });
  const state = snapshot || (queue?.store
    ? (queue.store.section ? await Promise.all([
      queue.store.section('items'),
      queue.store.section('accounts'),
      queue.store.section('vpnSlots')
    ]).then(([items, accounts, vpnSlotsState]) => ({ items, accounts, vpnSlots: vpnSlotsState })) : await queue.store.load())
    : {});
  const counts = snapshot?.counts || (state.items || []).reduce((result, item) => {
    const key = item.state || 'unknown';
    result[key] = (result[key] || 0) + 1;
    return result;
  }, {});
  let vpnHealth;
  let vpnAccounts;
  if (vpnSlots) {
    const accounts = (state.accounts || []).filter(entry => entry.enabled !== false && (!account || entry.id === account));
    vpnAccounts = await Promise.all(accounts.map(async entry => {
      let result;
      let timer;
      const controller = new AbortController();
      try {
        const check = Promise.resolve().then(() => vpnSlots.health(entry.id, { signal: controller.signal }));
        result = Number.isFinite(vpnHealthTimeoutMs) && vpnHealthTimeoutMs > 0
          ? await Promise.race([check, new Promise((_, reject) => {
            timer = setTimeout(() => {
              const error = Object.assign(new Error('Report VPN health deadline exceeded'), { code: 'REPORT_VPN_HEALTH_TIMEOUT' });
              controller.abort(error);
              reject(error);
            }, vpnHealthTimeoutMs);
          })]) : await check;
      } catch (error) {
        result = { healthy: false, reason: error?.code === 'REPORT_VPN_HEALTH_TIMEOUT' ? 'health_check_timeout' : 'health_check_failed' };
      } finally { clearTimeout(timer); }
      return { accountId: entry.id, slot: state.vpnSlots?.[entry.id] ?? null,
        healthy: result?.healthy === true, active: result?.active === true || result?.healthy === true,
        lastError: result?.lastError || result?.reason || null };
    }));
    vpnHealth = { healthy: vpnAccounts.length > 0 && vpnAccounts.every(entry => entry.healthy),
      active: vpnAccounts.some(entry => entry.active), account: account || null, reconnects: 0,
      lastError: vpnAccounts.find(entry => !entry.healthy)?.lastError || null };
  } else {
    vpnHealth = vpn?.health ? await vpn.health() : { active: false, healthy: false, account: null, reconnects: 0, lastError: null };
  }
  const operational = {
    lockHeld: Boolean(lock?.locked),
    vpnHealthy: Boolean(vpnHealth.healthy),
    vpnAccount: vpnHealth.account || null,
    reconnects: vpnHealth.reconnects || 0,
    lastError: vpnHealth.lastError || null,
    ...(vpnAccounts ? { vpnAccounts } : {}),
    ...(health || {})
  };
  return {
    cycleState: cycleState.state,
    runId: cycleState.runId || null,
    account: account || null,
    queueLength: counts.pending || 0,
    counts: {
      pending: counts.pending || 0,
      processing: counts.processing || 0,
      failed: counts.failed || 0,
      ambiguous: counts.ambiguous || 0,
      done: counts.done || 0,
      published: counts.published || 0,
      successful: (counts.published || 0) + (counts.done || 0)
    },
    vpnActive: vpnSlots ? Boolean(vpnHealth.active) : Boolean(vpn?.isActive?.(account)),
    operational,
    generatedAt: new Date().toISOString()
  };
}
module.exports = { projectStatus };

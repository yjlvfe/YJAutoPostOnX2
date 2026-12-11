'use strict';
const crypto = require('node:crypto');
const fs = require('node:fs');
const fail = code => Object.assign(new Error(code), {code});
const keys = ['accountId','slot','bindingId','generation','leaseId'];
const IDLE_OWNER_ACK = 'idle_no_live_lease';

function isIdleExpected(x) {
  return Boolean(x && x.mode === 'idle' && x.leaseId === null);
}

function valid(x) {
  if (!x || !Number.isInteger(x.slot) || x.slot < 0 || x.slot >= 5) return false;
  for (const k of ['accountId', 'bindingId', 'generation']) {
    if (typeof x[k] !== 'string' || x[k].trim().length === 0 || x[k].length > 256) return false;
  }
  if (x.mode === 'idle') {
    return x.leaseId === null;
  }
  if (x.mode !== undefined && x.mode !== 'bound') return false;
  return typeof x.leaseId === 'string' && x.leaseId.length > 0 && x.leaseId.length <= 256;
}

function same(a,b) {
  return valid(a) && valid(b) && (a.mode || 'bound') === (b.mode || 'bound') && keys.every(k=>a[k]===b[k]);
}

function matches(receipt,cmd,id) {
  if (!same(receipt, id) || receipt.commandId !== cmd || receipt.deleted !== true) return false;
  if (isIdleExpected(id)) return receipt.ownerAck === IDLE_OWNER_ACK;
  return receipt.ownerAck === id.leaseId;
}

// One SQL statement / MVCC snapshot. Hash the account revision locally; never send its path over IPC.
async function snapshot(client,id, {draftKey, draftToken, orphanOnly=false, allowIdle=false, idleOnly=false}={}) {
  if (!client?.query || !id) return null;
  const {rows:[r]}=await client.query(`SELECT v.slot_index,
    CASE
      WHEN v.source_json IS NOT NULL AND left(btrim(v.source_json, E' \\t\\r\\n\\f\\v'), 1) = '{'
        THEN NULLIF(btrim(COALESCE(v.source_json::jsonb->>'bindingId', ''), E' \\t\\r\\n\\f\\v'), '')
      ELSE NULL
    END AS binding,
    s.lease_id,
    EXISTS(SELECT 1 FROM public.session_leases sl WHERE sl.account_id=v.account_id) AS has_any_lease,
    a.id AS saved,a.enabled,a.cookie_file,a.check_generation,a.source_json::jsonb->>'needsOwnerCaptcha' AS captcha,
    EXISTS(SELECT 1 FROM telegram_users WHERE payload_json::jsonb->'draft'->>'id'=v.account_id) AS drafted,
    EXISTS(SELECT 1 FROM telegram_users WHERE user_key=$2 AND payload_json::jsonb->'draft'->>'id'=v.account_id AND payload_json::jsonb->>'flowToken' IS NOT DISTINCT FROM $3) AS original
    FROM vpn_slots v
    LEFT JOIN public.session_leases s ON s.account_id=v.account_id AND s.lease_state='bound'
    LEFT JOIN accounts a ON a.id=v.account_id WHERE v.account_id=$1`,[id,draftKey??null,draftToken??null]);
  if (!r || (draftKey!=null && (!r.original || r.saved)) || (orphanOnly && (r.drafted || r.saved))) return null;
  const generation=crypto.createHash('sha256').update(JSON.stringify([r.saved,r.enabled,r.cookie_file,r.check_generation,r.captcha])).digest('hex');
  if (r.lease_id) {
    if (idleOnly) return null;
    const expected={accountId:id,slot:r.slot_index,bindingId:r.binding,generation,leaseId:r.lease_id};
    return valid(expected)?expected:null;
  }
  if ((!allowIdle && !idleOnly) || r.has_any_lease) return null;
  const idleExpected={accountId:id,slot:r.slot_index,bindingId:r.binding,generation,leaseId:null,mode:'idle'};
  return valid(idleExpected)?idleExpected:null;
}

function idleSnapshot(client, id, opts = {}) {
  return snapshot(client, id, { ...opts, allowIdle: true, idleOnly: true });
}

const unknown=(commandId=null)=>({released:false,status:'unknown',commandId});

function hasLiveLocalOwnerForAccount({ accountId, workerPool, sessionGuardRegistry }) {
  if (workerPool) {
    if (typeof workerPool.hasWorker === 'function' && workerPool.hasWorker(accountId)) return true;
    if (workerPool.workers instanceof Map && workerPool.workers.has(accountId)) return true;
    if (workerPool.pendingOpenTasks instanceof Map && workerPool.pendingOpenTasks.has(accountId)) return true;
    if (workerPool.draining instanceof Map && workerPool.draining.has(accountId)) return true;
  }
  const registry = sessionGuardRegistry || workerPool?.sessionGuardRegistry || null;
  if (registry?.boundReceipts instanceof Map) {
    for (const rec of registry.boundReceipts.values()) {
      if (rec && rec.account_id === accountId) return true;
    }
  }
  return false;
}

function readLocalHostIdentity() {
  try {
    return `${fs.readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim()}:${fs.readlinkSync('/proc/self/ns/pid')}`;
  } catch {
    return null;
  }
}

function buildKnownOtherDirectXIdentities(knownOtherLeases, accountId, localHostIdentity) {
  const identities = new Set();
  if (!Array.isArray(knownOtherLeases) || !localHostIdentity) return identities;
  for (const lease of knownOtherLeases) {
    if (!lease || !lease.account_id || lease.account_id === accountId) continue;
    if (lease.lease_state && lease.lease_state !== 'bound') continue;
    if (lease.host_identity !== localHostIdentity) continue;
    const pid = Number(lease.child_pid);
    const starttime = lease.child_starttime != null ? String(lease.child_starttime) : '';
    if (Number.isSafeInteger(pid) && pid > 0 && starttime) {
      identities.add(`${pid}:${starttime}`);
    }
    let descendants = [];
    if (Array.isArray(lease.descendant_identities)) {
      descendants = lease.descendant_identities;
    } else if (typeof lease.descendant_identities === 'string') {
      try {
        const parsed = JSON.parse(lease.descendant_identities);
        if (Array.isArray(parsed)) descendants = parsed;
      } catch {}
    }
    for (const desc of descendants) {
      const dPid = Number(desc?.pid);
      const dStart = desc?.starttime != null ? String(desc.starttime) : '';
      if (Number.isSafeInteger(dPid) && dPid > 0 && dStart) {
        identities.add(`${dPid}:${dStart}`);
      }
    }
  }
  return identities;
}

async function hasLiveProcessForAccount({ accountId, scanProcessesFn, knownOtherLeases = [], hostIdentity } = {}) {
  if (typeof scanProcessesFn !== 'function') return false;
  const procs = await Promise.resolve().then(() => scanProcessesFn());
  if (!Array.isArray(procs)) return true;
  const resolvedHost = typeof hostIdentity === 'function'
    ? hostIdentity()
    : (hostIdentity !== undefined ? hostIdentity : readLocalHostIdentity());
  const knownOther = buildKnownOtherDirectXIdentities(knownOtherLeases, accountId, resolvedHost);
  return procs.some(p => {
    if (!p || !p.directX) return false;
    if (p.accountId != null) return p.accountId === accountId;
    if (Array.isArray(p.argv) && p.argv.some(arg => typeof arg === 'string' && arg.includes(accountId))) return true;
    if (typeof p.cmdline === 'string' && p.cmdline.includes(accountId)) return true;
    // processIdentity.scanProcesses() returns { pid, state, ppid, pgid, sid, starttime, directX }
    // without accountId/argv/cmdline. Fail closed on any live directX process unless its exact
    // (pid, starttime) is proven owned by another account's committed bound session_leases row on this host.
    const pid = Number(p.pid);
    const starttime = p.starttime != null ? String(p.starttime) : '';
    if (Number.isSafeInteger(pid) && pid > 0 && starttime && knownOther.has(`${pid}:${starttime}`)) {
      return false;
    }
    return true;
  });
}

async function execute({store,vpnSlots,workerPool,sessionGuardRegistry=null,scanProcessesFn=null,hostIdentity=undefined},command) {
  const expected=command?.payload?.expected,commandId=command?.commandId;
  if (!valid(expected)||command.payload.accountId!==expected.accountId||!commandId) throw fail('VPN_RELEASE_IDENTITY_REQUIRED');
  const {accountId,slot,leaseId}=expected;
  const idleMode=isIdleExpected(expected);
  // The controller is the sole runtime route allocator; retain its slot writer until commit. Never destroy a device.
  return vpnSlots._withSlotWriter(slot,()=>store.importTransaction(async repo=>{
    const key='vpnReleaseReceipt:'+commandId;
    const prior=await repo.one('SELECT value_json FROM operational_state WHERE key=$1',[key]);
    if(prior){const r=JSON.parse(prior.value_json);if(!matches(r,commandId,expected))throw fail('VPN_RELEASE_RECEIPT_CONFLICT');return r;}
    // Store transaction already owns the shared business-state write fence. Worker admission takes the same per-account lock in shared mode before spawn.
    await repo.client.query('SELECT pg_advisory_xact_lock(hashtextextended($1,7193))',[accountId]);

    let ack;
    if (idleMode) {
      // Lock the exact vpn_slots row and any session_leases rows for this account inside the exclusive TX.
      await repo.client.query('SELECT account_id, slot_index FROM vpn_slots WHERE account_id=$1 FOR UPDATE',[accountId]);
      const leaseRows = await repo.client.query(
        'SELECT lease_id, lease_state, child_pid FROM public.session_leases WHERE account_id=$1 FOR UPDATE',
        [accountId]
      );
      if (leaseRows.rows && leaseRows.rows.length > 0) throw fail('VPN_RELEASE_ACTIVE_LEASE_EXISTS');
      if (hasLiveLocalOwnerForAccount({ accountId, workerPool, sessionGuardRegistry })) throw fail('VPN_RELEASE_ACTIVE_WORKER_EXISTS');
      const otherLeaseRows = typeof scanProcessesFn === 'function'
        ? await repo.client.query(
          `SELECT account_id, lease_id, lease_state, host_identity, child_pid, child_starttime, child_pgid, child_sid, descendant_identities
           FROM public.session_leases
           WHERE account_id IS NOT NULL
             AND account_id <> $1
             AND lease_state = 'bound'
             AND child_pid IS NOT NULL
             AND child_starttime IS NOT NULL`,
          [accountId]
        )
        : { rows: [] };
      if (await hasLiveProcessForAccount({
        accountId,
        scanProcessesFn,
        knownOtherLeases: otherLeaseRows.rows || [],
        hostIdentity
      })) throw fail('VPN_RELEASE_ACTIVE_CHILD_EXISTS');
      const original=await snapshot(repo.client,accountId,{orphanOnly:command.payload.reason==='release_draft',allowIdle:true,idleOnly:true});
      if(!same(original,expected))throw fail('VPN_RELEASE_STALE_OR_UNPROVEN');
      if([...vpnSlots.readers].some(r=>r.slot===slot))throw fail('VPN_RELEASE_READERS_PENDING');
      if(await repo.one('SELECT 1 FROM public.session_leases WHERE account_id=$1',[accountId]))throw fail('VPN_RELEASE_ACTIVE_LEASE_EXISTS');
      ack=IDLE_OWNER_ACK;
    } else {
      const original=await snapshot(repo.client,accountId,{orphanOnly:command.payload.reason==='release_draft'});
      if(!same(original,expected))throw fail('VPN_RELEASE_STALE_OR_UNPROVEN');
      let deadline;
      // Never pin the canonical writer indefinitely. A late cleanup still belongs
      // to its captured worker; timeout can never proceed to unmap or emit a receipt.
      try { ack=await Promise.race([workerPool.drainOwnedVpn(expected),new Promise((_,reject)=>{deadline=setTimeout(()=>reject(fail('VPN_RELEASE_ACK_PENDING')),1500);})]); }
      finally { clearTimeout(deadline); }
      if(ack!==leaseId)throw fail('VPN_RELEASE_OWNER_UNPROVEN');
      // Do not wait on pending opens under a store lock. A future retry cannot infer an ACK from their absence.
      if([...vpnSlots.readers].some(r=>r.slot===slot))throw fail('VPN_RELEASE_READERS_PENDING');
      if(await repo.one('SELECT 1 FROM public.session_leases WHERE account_id=$1',[accountId]))throw fail('VPN_RELEASE_SESSION_REMAINS');
    }

    if (typeof store.deleteBoundVpnSlotInTx === 'function') {
      const deletedRow = await store.deleteBoundVpnSlotInTx(repo.client, { accountId, slot, bindingId: expected.bindingId });
      if (!deletedRow || deletedRow.account_id !== accountId || Number(deletedRow.slot_index) !== slot) {
        throw fail('VPN_RELEASE_DELETE_UNPROVEN');
      }
      repo.changed = true;
      repo.stateChanged = true;
    } else {
      const header=await repo.header();
      if(header.vpnSlots?.[accountId]!==slot || header.vpnBindingIds?.[accountId]!==expected.bindingId)throw fail('VPN_RELEASE_BINDING_CHANGED');
      delete header.vpnSlots[accountId]; await repo.saveHeader(header);
    }
    if(await repo.one('SELECT 1 FROM vpn_slots WHERE account_id=$1 OR slot_index=$2',[accountId,slot]))throw fail('VPN_RELEASE_DELETE_UNPROVEN');
    const receipt={...expected,commandId,ownerAck:ack,deleted:true};
    await repo.execute('INSERT INTO operational_state(key,value_json) VALUES($1,$2)',[key,JSON.stringify(receipt)]);return receipt;
  }));
}
module.exports={IDLE_OWNER_ACK,isIdleExpected,valid,same,matches,snapshot,idleSnapshot,execute,unknown};

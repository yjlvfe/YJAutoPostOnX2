'use strict';

const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const fs = require('node:fs/promises');
const path = require('node:path');
const os = require('node:os');
const { isPublicIp } = require('./publicIp');
const { normalizeAccountId, occupiesActiveSlot } = require('./accounts');

const exec = promisify(execFile);
const BASE_PORT = 18801;
const MAX_SLOTS = 5;
const MAX_HOST_NORDVPN_CONTAINERS = Number(process.env.MAX_HOST_NORDVPN_CONTAINERS || 7);
const CONTAINER_PREFIX = 'yj_autopost_vpn_';
const DEFAULT_VPN_VERSION = '6.0.2';
const PINNED_VPN_IMAGE = `yj_autopost_vpn_image:${DEFAULT_VPN_VERSION}`;
const VPN_IMAGE = process.env.VPN_IMAGE || PINNED_VPN_IMAGE;
const OWNER = 'yj-autopost';
const CONTRACT = 'independent-v1';
const TOKEN_TARGET = '/run/secrets/nordvpn_token';
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
// Race only the caller's wait; the serialized writer keeps its lock until work settles.
async function abortable(work, signal) {
  signal?.throwIfAborted();
  if (!signal) return work();
  let abort;
  const cancelled = new Promise((_, reject) => {
    abort = () => reject(signal.reason);
    signal.addEventListener('abort', abort, { once: true });
  });
  try { return await Promise.race([Promise.resolve().then(() => { signal.throwIfAborted(); return work(); }), cancelled]); }
  finally { signal.removeEventListener('abort', abort); }
}

/**
 * Deduplicates concurrent in-flight async operations under one shared AbortController.
 * Cancelling an individual caller's signal detaches only that waiter; the underlying
 * controller aborts only when active waiters reach zero.
 */
function joinRefcountedFlight(flights, key, factory, { signal, reuseExisting = true, mapResult = x => x, disposeResult = () => {} } = {}) {
  signal?.throwIfAborted();
  let flight = reuseExisting ? flights.get(key) : null;
  if (!flight) {
    const controller = new AbortController();
    const entry = { controller, waiters: 0, promise: null, result: null };
    entry.dispose = () => { if (entry.waiters === 0 && entry.result) { disposeResult(entry.result); entry.result = null; } };
    entry.promise = Promise.resolve()
      .then(() => factory(controller.signal))
      .then(result => { entry.result = result; entry.dispose(); return result; })
      .finally(() => {
        if (flights.get(key) === entry) flights.delete(key);
      });
    entry.promise.catch(() => {});
    if (reuseExisting || !flights.has(key)) {
      flights.set(key, entry);
    }
    flight = entry;
  }
  flight.waiters++;
  let settled = false;
  let onAbort;
  const detachWaiter = () => {
    if (settled) return;
    settled = true;
    signal?.removeEventListener('abort', onAbort);
    flight.waiters = Math.max(0, flight.waiters - 1);
    if (flight.waiters === 0) {
      if (flights.get(key) === flight) flights.delete(key);
      flight.controller.abort(signal?.reason || new Error('Aborted'));
      flight.dispose();
    }
  };
  return new Promise((resolve, reject) => {
    onAbort = () => {
      const reason = signal.reason;
      detachWaiter();
      reject(reason);
    };
    if (signal?.aborted) {
      onAbort();
      return;
    }
    signal?.addEventListener('abort', onAbort, { once: true });
    flight.promise.then(
      val => {
        if (settled) return;
        settled = true;
        signal?.removeEventListener('abort', onAbort);
        // Transfer ownership before dropping the shared preparation hold.
        try { resolve(mapResult(val)); } catch (err) { reject(err); }
        finally { flight.waiters = Math.max(0, flight.waiters - 1); flight.dispose(); }
      },
      err => {
        if (settled) return;
        settled = true;
        signal?.removeEventListener('abort', onAbort);
        flight.waiters = Math.max(0, flight.waiters - 1);
        reject(err);
      }
    );
  });
}
const EXIT_IP_SERVICES = Object.freeze([
  'https://api.ipify.org',
  'https://icanhazip.com',
  'https://ifconfig.me/ip'
]);

function normalizeSubnet(ip) {
  if (!ip || typeof ip !== 'string') return null;
  const parts = ip.split('/')[0].trim().split('.');
  return parts.length >= 3 ? `${parts[0]}.${parts[1]}.${parts[2]}` : null;
}

function normalizeSubnetSet(entries) {
  const set = new Set();
  for (const entry of entries || []) {
    const raw = typeof entry === 'string' ? entry : entry?.subnet;
    const norm = normalizeSubnet(raw);
    if (norm) set.add(norm);
  }
  return set;
}

function parseNordVpnHostname(raw) {
  if (!raw || typeof raw !== 'string') return null;
  const hostLine = raw.match(/^Hostname:[ \t]*([^\r\n]+)[ \t]*$/im);
  const candidate = (hostLine ? hostLine[1] : raw).trim().toLowerCase();
  if (!candidate || candidate.length > 253) return null;
  if (!/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+nordvpn\.com$/.test(candidate)) return null;
  return candidate;
}

function parseNordVpnStatus(raw) {
  const text = typeof raw === 'string' ? raw : '';
  const connected = /^Status:[ \t]*Connected[ \t]*$/im.test(text);
  const hostname = /^Hostname:[ \t]*([^\r\n]+)[ \t]*$/im.test(text) ? parseNordVpnHostname(text) : null;
  const ipMatch = text.match(/^IP:[ \t]*([^\r\n]+)[ \t]*$/im);
  const ipCandidate = ipMatch ? ipMatch[1].trim() : null;
  const ip = ipCandidate && isPublicIp(ipCandidate) ? ipCandidate : null;
  return { connected, hostname, ip };
}

function slotPort(slot) {
  if (!Number.isInteger(slot) || slot < 0 || slot >= MAX_SLOTS) throw new Error('VPN slot out of range 0-4');
  return BASE_PORT + slot;
}
function containerName(slot) { slotPort(slot); return `${CONTAINER_PREFIX}${slot + 1}`; }

function normalizeSlotIndex(slot) {
  if (slot === null || slot === undefined || typeof slot === 'boolean' || (typeof slot === 'string' && !slot.trim())) {
    throw Object.assign(new Error(`VPN slot ${slot} out of range 0-${MAX_SLOTS - 1}`), { code: 'VPN_SLOT_OUT_OF_RANGE', slot });
  }
  const num = Number(slot);
  if (!Number.isInteger(num) || num < 0 || num >= MAX_SLOTS) {
    throw Object.assign(new Error(`VPN slot ${slot} out of range 0-${MAX_SLOTS - 1}`), { code: 'VPN_SLOT_OUT_OF_RANGE', slot });
  }
  return num;
}

function isNordVpnClientContainer(name, image = '') {
  const n = String(name || '').replace(/^\//, '').trim();
  const img = String(image || '').trim();
  if (n.endsWith('-socks') || img.includes('-socks') || n.includes('socks-')) return false;
  if (/^yj_autopost_vpn_[1-5]$/.test(n)) return true;
  if (/nordvpn/i.test(n) || /nordvpn/i.test(img) || /^yj_autopost_vpn_/.test(n)) return true;
  return false;
}

function normalizeVpnSlots(rawSlots) {
  if (!rawSlots || typeof rawSlots !== 'object') return {};
  const normalized = {};
  const seenSlots = new Map();
  for (const [rawId, rawSlot] of Object.entries(rawSlots)) {
    let accountId;
    try {
      accountId = normalizeAccountId(rawId);
    } catch {
      throw Object.assign(new Error(`Invalid account id in VPN slots: ${rawId}`), { code: 'VPN_MAPPING_CONFLICT', accountId: rawId });
    }
    const slot = Number(rawSlot);
    if (!Number.isInteger(slot) || slot < 0 || slot >= MAX_SLOTS) {
      throw Object.assign(new Error(`VPN slot ${rawSlot} for account ${accountId} out of range 0-${MAX_SLOTS - 1}`), { code: 'VPN_MAPPING_CONFLICT', accountId, slot: rawSlot });
    }
    if (seenSlots.has(slot)) {
      throw Object.assign(
        new Error(`Duplicate VPN slot ${slot} assigned to both ${seenSlots.get(slot)} and ${accountId}`),
        { code: 'VPN_MAPPING_CONFLICT', slot, accounts: [seenSlots.get(slot), accountId] }
      );
    }
    seenSlots.set(slot, accountId);
    normalized[accountId] = slot;
  }
  return normalized;
}

function isCompatibleVpnImage(img) {
  if (typeof img !== 'string') return false;
  const trimmed = img.trim();
  if (!trimmed || trimmed.endsWith(':latest')) return false;
  return trimmed === PINNED_VPN_IMAGE;
}

async function validateTokenFile(file) {
  if (!file || !path.isAbsolute(file) || /[,\n\r]/.test(file)) {
    throw new Error('Set NORDVPN_TOKEN_FILE to an absolute, private token file path');
  }
  const stat = await fs.lstat(file).catch(() => null);
  if (!stat?.isFile() || stat.isSymbolicLink() || (stat.mode & 0o077) !== 0 ||
      ![0, process.getuid?.()].includes(stat.uid) || stat.size < 1 || stat.size > 4096) {
    throw new Error('VPN token file must be a private regular file (0600 or 0400), owned by the service user or root');
  }
  return file;
}

/** Dependency injection keeps tests away from the real Docker daemon and credentials. */
function createDockerRuntime({
  command = exec,
  wait = sleep,
  now = Date.now,
  tokenFileValidator = validateTokenFile,
  serverIp: initialServerIp = null,
  networkInterfaces = () => os.networkInterfaces(),
  allowContainerCreate: defaultAllowContainerCreate = false,
  healthCacheTtlMs = 60_000,
  unhealthyCacheTtlMs = 0,
  teardownWaitMs = (process.env.NODE_ENV === 'test' || process.env.YJ_TEST_MODE === '1') ? 0 : 30000
} = {}) {
  let cachedServerIp = (initialServerIp && isPublicIp(String(initialServerIp).trim()))
    ? String(initialServerIp).trim()
    : null;
  const healthCache = new Map();
  const healthFlights = new Map();
  const pinnedServerCache = new Map();
  function invalidateHealthCache(slot) {
    if (slot == null) {
      healthCache.clear();
      healthFlights.clear();
      pinnedServerCache.clear();
      return;
    }
    healthCache.delete(slot);
    healthFlights.delete(slot);
    pinnedServerCache.delete(slot);
  }

  async function execCommand(args, timeout = 15_000, { signal } = {}) {
    signal?.throwIfAborted();
    try {
      const result = await command('docker', args, { timeout, maxBuffer: 1024 * 1024, signal });
      signal?.throwIfAborted();
      return result;
    } catch (err) {
      signal?.throwIfAborted();
      const combined = `${err?.message || ''} ${err?.stderr || ''} ${err?.stdout || ''}`;
      if (/Too many connection attempts/i.test(combined)) {
        throw Object.assign(
          new Error(`VPN Docker ${args[0]} failed: Too many connection attempts`),
          { code: 'VPN_PROVIDER_RATE_LIMIT', providerError: 'RATE_LIMIT' }
        );
      }
      if (/Session Limit Reached|maximum number of devices|device limit/i.test(combined)) {
        throw Object.assign(
          new Error(`VPN Docker ${args[0]} failed: Session Limit Reached`),
          { code: 'VPN_PROVIDER_SESSION_LIMIT', providerError: 'SESSION_LIMIT' }
        );
      }
      throw new Error(`VPN Docker ${args[0]} failed`); // Never relay Docker inspect/env or raw command stderr.
    }
  }
  const docker = execCommand;

  async function containerStatus(slot, { signal } = {}) {
    const name = containerName(slot);
    signal?.throwIfAborted();
    try {
      const { stdout } = await docker(['container', 'inspect', name], 15_000, { signal });
      const [info] = JSON.parse(stdout);
      const labels = info.Config?.Labels || {};
      const img = info.Config?.Image || '';
      const imageCompatible = isCompatibleVpnImage(img);
      return {
        exists: true, running: info.State?.Running === true, status: info.State?.Status,
        healthy: info.State?.Health?.Status === 'healthy', healthStatus: info.State?.Health?.Status || null,
        owned: labels['io.yj-autopost.owner'] === OWNER && labels['io.yj-autopost.slot'] === String(slot),
        compatible: labels['io.yj-autopost.contract'] === CONTRACT && imageCompatible,
        name
      };
    } catch {
      signal?.throwIfAborted();
      // Distinguish an absent container from an inaccessible daemon before any run/removal.
      const { stdout } = await docker(['container', 'ls', '-a', '--filter', `name=^/${name}$`, '--format', '{{.Names}}'], 15_000, { signal });
      if (stdout.trim()) throw new Error(`Cannot inspect VPN container ${name}`);
      return { exists: false, running: false, healthy: false, name };
    }
  }
  async function getExitIp(port, { signal, perRequestTimeoutSec = 10, maxAttemptsPerService = 2, overallTimeoutMs = null } = {}) {
    if (!Number.isInteger(port) || port < BASE_PORT || port >= BASE_PORT + MAX_SLOTS) throw new Error('VPN proxy port out of range');
    signal?.throwIfAborted();
    const timeoutSec = Math.max(1, Math.trunc(Number(perRequestTimeoutSec) || 10));
    const attempts = Math.max(1, Math.trunc(Number(maxAttemptsPerService) || 2));
    const deadlineMs = Number.isFinite(Number(overallTimeoutMs)) && Number(overallTimeoutMs) > 0
      ? (now() + Number(overallTimeoutMs))
      : null;
    for (const serviceUrl of EXIT_IP_SERVICES) {
      for (let attempt = 0; attempt < attempts; attempt++) {
        signal?.throwIfAborted();
        if (deadlineMs != null && now() >= deadlineMs) return null;
        const remainingSec = deadlineMs != null
          ? Math.max(1, Math.min(timeoutSec, Math.ceil((deadlineMs - now()) / 1000)))
          : timeoutSec;
        try {
          const { stdout } = await command('curl', ['--noproxy', '', '--socks5-hostname', `127.0.0.1:${port}`,
            '--ipv4', '--fail', '--max-time', String(remainingSec), '--silent', serviceUrl], { timeout: (remainingSec + 2) * 1000, signal });
          signal?.throwIfAborted();
          const ip = stdout.trim();
          if (isPublicIp(ip)) return ip;
        } catch {
          signal?.throwIfAborted();
          if (deadlineMs != null && now() >= deadlineMs) return null;
          if (attempt + 1 < attempts) await abortable(() => wait(500), signal);
        }
      }
    }
    return null;
  }
  async function getServerIp() {
    if (cachedServerIp) return cachedServerIp;

    // 1. Check configured process.env.SERVER_IP || process.env.HOST_DIRECT_IP or config()
    let configuredIp = (process.env.SERVER_IP || process.env.HOST_DIRECT_IP || '').trim();
    if (!configuredIp) {
      try {
        const { config } = require('./env');
        const envConf = config();
        if (envConf) {
          if (typeof envConf.SERVER_IP === 'string') {
            configuredIp = envConf.SERVER_IP.trim();
          } else if (typeof envConf.HOST_DIRECT_IP === 'string') {
            configuredIp = envConf.HOST_DIRECT_IP.trim();
          }
        }
      } catch {}
    }
    if (configuredIp && isPublicIp(configuredIp)) {
      cachedServerIp = configuredIp;
      return cachedServerIp;
    }

    // 2. Check local network interfaces for a public IPv4 address (no outbound curl fallback)
    try {
      const interfaces = networkInterfaces();
      for (const iface of Object.values(interfaces || {})) {
        for (const net of iface || []) {
          if ((net.family === 'IPv4' || net.family === 4) && !net.internal && isPublicIp(net.address)) {
            cachedServerIp = net.address;
            return cachedServerIp;
          }
        }
      }
    } catch {}

    return null;
  }
  async function _runHealthCheckUncached(slot, { signal, timeoutSec, maxAttempts, overallTimeoutMs } = {}) {
    const port = slotPort(slot);
    signal?.throwIfAborted();
    let status;
    try { status = await containerStatus(slot, { signal }); } catch { signal?.throwIfAborted(); return { healthy: false, reason: 'docker_unavailable', slot }; }
    if (!status.running) return { healthy: false, reason: 'container_not_running', healthStatus: status.healthStatus || null, name: status.name, slot };
    if (!status.owned || !status.compatible) return { healthy: false, reason: 'image_migration_required', healthStatus: status.healthStatus || null, name: status.name, slot };
    if (!status.healthy) return { healthy: false, reason: 'container_not_healthy', healthStatus: status.healthStatus || null, name: status.name, slot };
    const exitIp = await getExitIp(port, {
      signal,
      ...(timeoutSec != null ? { perRequestTimeoutSec: timeoutSec } : {}),
      ...(maxAttempts != null ? { maxAttemptsPerService: maxAttempts } : {}),
      ...(overallTimeoutMs != null ? { overallTimeoutMs } : {})
    });
    signal?.throwIfAborted();
    if (!exitIp) return { healthy: false, reason: 'proxy_unreachable', name: status.name, slot };
    const serverIp = await getServerIp();
    signal?.throwIfAborted();
    if (!serverIp) return { healthy: false, reason: 'server_ip_unavailable', name: status.name, slot };
    if (exitIp === serverIp) return { healthy: false, reason: 'ip_leak_detected', name: status.name, slot };
    return { healthy: true, exitIp, name: status.name, port, slot };
  }
  async function healthCheck(slot, { signal, force = false, timeoutSec, maxAttempts, overallTimeoutMs } = {}) {
    slotPort(slot);
    signal?.throwIfAborted();
    if (!force) {
      const cached = healthCache.get(slot);
      if (cached && now() < cached.expiresAt) {
        return { ...cached.result };
      }
    }
    const result = await joinRefcountedFlight(
      healthFlights,
      slot,
      async sharedSignal => {
        const res = await _runHealthCheckUncached(slot, { signal: sharedSignal, timeoutSec, maxAttempts, overallTimeoutMs });
        const ttl = res.healthy ? healthCacheTtlMs : unhealthyCacheTtlMs;
        if (ttl > 0) {
          healthCache.set(slot, { result: { ...res }, expiresAt: now() + ttl });
        } else {
          healthCache.delete(slot);
        }
        return res;
      },
      { signal, reuseExisting: !force }
    );
    return { ...result };
  }
  async function verifyPersistentVolumesExist(name) {
    for (const volumeName of [`${name}_state`, `${name}_auth`]) {
      try {
        const { stdout } = await docker(['volume', 'inspect', volumeName]);
        const parsed = JSON.parse(stdout || '[]');
        if (!Array.isArray(parsed) || parsed.length === 0) {
          throw new Error('Volume missing');
        }
      } catch {
        throw Object.assign(
          new Error(`Persistent NordVPN volume ${volumeName} does not exist; refusing container creation to protect host device limit (${MAX_HOST_NORDVPN_CONTAINERS})`),
          { code: 'VPN_VOLUME_MISSING', volumeName }
        );
      }
    }
    return true;
  }
  async function verifyHostContainerCap(name = null, { signal } = {}) {
    signal?.throwIfAborted();
    const { stdout } = await docker(['ps', '-a', '--format', '{{.Names}}\t{{.Image}}'], 15_000, { signal });
    signal?.throwIfAborted();
    const lines = String(stdout || '').split(/\r?\n/).map(l => l.trim()).filter(Boolean);
    const nordContainers = lines.filter(line => {
      const [cName, cImg] = line.split('\t');
      return isNordVpnClientContainer(cName, cImg);
    });
    const targetName = name ? String(name).replace(/^\//, '') : null;
    const alreadyPresent = targetName && nordContainers.some(l => l.split('\t')[0].replace(/^\//, '') === targetName);
    const effectiveCount = alreadyPresent ? nordContainers.length : nordContainers.length + (targetName ? 1 : 0);

    if (nordContainers.length > MAX_HOST_NORDVPN_CONTAINERS || effectiveCount > MAX_HOST_NORDVPN_CONTAINERS) {
      throw Object.assign(
        new Error(`Host-wide NordVPN container cap (${nordContainers.length}/${MAX_HOST_NORDVPN_CONTAINERS}) exceeded${name ? `; refusing to create ${name}` : ''}`),
        { code: 'VPN_CONTAINER_CAP_EXCEEDED', count: nordContainers.length, max: MAX_HOST_NORDVPN_CONTAINERS }
      );
    }
    return { count: nordContainers.length, max: MAX_HOST_NORDVPN_CONTAINERS };
  }
  async function checkHostCapCompliance({ signal } = {}) {
    signal?.throwIfAborted();
    const { stdout } = await docker(['ps', '-a', '--format', '{{.Names}}\t{{.Image}}\t{{.Status}}'], 15_000, { signal });
    signal?.throwIfAborted();
    const lines = String(stdout || '').split(/\r?\n/).map(l => l.trim()).filter(Boolean);
    const clients = [];
    const helpers = [];
    for (const line of lines) {
      const [cName, cImg, cStatus] = line.split('\t');
      if (isNordVpnClientContainer(cName, cImg)) {
        clients.push({ name: cName, image: cImg, status: cStatus });
      } else if (/socks/i.test(cName) || /socks/i.test(cImg)) {
        helpers.push({ name: cName, image: cImg, status: cStatus });
      }
    }
    return {
      compliant: clients.length <= MAX_HOST_NORDVPN_CONTAINERS,
      clientCount: clients.length,
      maxAllowed: MAX_HOST_NORDVPN_CONTAINERS,
      clients,
      helpers
    };
  }
  async function readPinnedFile(name, { signal } = {}) {
    try {
      const { stdout } = await docker(['exec', name, 'sh', '-c', 'cat /var/lib/nordvpn/yj-server 2>/dev/null || true'], 10_000, { signal });
      return parseNordVpnHostname(stdout);
    } catch (err) {
      if (signal?.aborted) throw err;
      return null;
    }
  }
  async function writePinnedServerAtomic(name, hostname, { signal } = {}) {
    const valid = parseNordVpnHostname(hostname);
    if (!valid) return null;
    await docker(
      ['exec', name, 'sh', '-c', `printf '%s\\n' "${valid}" > /var/lib/nordvpn/yj-server.new && mv /var/lib/nordvpn/yj-server.new /var/lib/nordvpn/yj-server`],
      10_000,
      { signal }
    );
    return valid;
  }
  async function reconnectContainer(slot, {
    country = 'United_States',
    forceRotate = false,
    burnedSubnets = [],
    blacklistedSubnets = [],
    pinnedIp = null,
    currentIp = null,
    signal
  } = {}) {
    slotPort(slot);
    const name = containerName(slot);
    const port = slotPort(slot);
    signal?.throwIfAborted();
    invalidateHealthCache(slot);
    const status = await containerStatus(slot, { signal });
    signal?.throwIfAborted();
    if (!status.exists) {
      throw Object.assign(new Error(`VPN container ${name} does not exist`), { code: 'VPN_CONTAINER_NOT_FOUND', name, slot });
    }
    const burnedSet = normalizeSubnetSet([...(burnedSubnets || []), ...(blacklistedSubnets || [])]);
    let usedPinnedTarget = false;
    if (!status.running) {
      await verifyPersistentVolumesExist(name);
      await verifyHostContainerCap(name, { signal });
      await docker(['start', name], 30_000, { signal });
    } else {
      const pinned = await readPinnedFile(name, { signal });
      let pinnedIsBurned = false;
      if (pinned && burnedSet.size > 0) {
        const candidateIp = pinnedIp || currentIp;
        if (candidateIp && burnedSet.has(normalizeSubnet(candidateIp))) {
          pinnedIsBurned = true;
        } else {
          try {
            const { stdout: stOut } = await docker(['exec', name, 'nordvpn', 'status'], 10_000, { signal });
            const parsed = parseNordVpnStatus(stOut);
            if (parsed.connected && parsed.hostname === pinned && parsed.ip && burnedSet.has(normalizeSubnet(parsed.ip))) {
              pinnedIsBurned = true;
            }
          } catch (err) {
            if (signal?.aborted) throw err;
          }
        }
      }
      const connectTarget = (pinned && !forceRotate && !pinnedIsBurned)
        ? pinned.replace(/\.nordvpn\.com$/i, '')
        : country;
      usedPinnedTarget = Boolean(pinned && !forceRotate && !pinnedIsBurned);
      // In-place reconnect via WireGuard tunnel; zero device registration
      try {
        await docker(['exec', name, 'nordvpn', 'connect', connectTarget], 25_000, { signal });
      } catch (err) {
        if (/Too many connection attempts/i.test(err?.message || '')) {
          throw Object.assign(err, { code: 'VPN_PROVIDER_RATE_LIMIT' });
        }
        throw err;
      }
    }
    invalidateHealthCache(slot);
    signal?.throwIfAborted();
    const check = await healthCheck(slot, { signal, force: true });
    let exitIp = check.exitIp || null;
    if (usedPinnedTarget) {
      const exitSubnet = normalizeSubnet(exitIp);
      if (exitIp && exitSubnet && burnedSet.has(exitSubnet)) {
        return {
          slot,
          name,
          port,
          proxy: `socks5h://127.0.0.1:${port}`,
          healthy: false,
          exitIp,
          reason: `subnet_blacklisted:${exitSubnet}`
        };
      }
      return {
        slot,
        name,
        port,
        proxy: `socks5h://127.0.0.1:${port}`,
        healthy: Boolean(check.healthy),
        exitIp,
        reason: check.reason || null
      };
    }

    // Connected to country/city: validate exit IP (not leaked, not burned) before persisting new pin.
    if (!exitIp && check.reason === 'container_not_healthy') {
      exitIp = await getExitIp(port, { signal, perRequestTimeoutSec: 4, maxAttemptsPerService: 1 });
      if (exitIp) {
        const serverIp = await getServerIp();
        if (!serverIp) {
          return {
            slot,
            name,
            port,
            proxy: `socks5h://127.0.0.1:${port}`,
            healthy: false,
            exitIp: null,
            reason: 'server_ip_unavailable'
          };
        }
        if (exitIp === serverIp) {
          return {
            slot,
            name,
            port,
            proxy: `socks5h://127.0.0.1:${port}`,
            healthy: false,
            exitIp: null,
            reason: 'ip_leak_detected'
          };
        }
      }
    }
    const exitSubnet = normalizeSubnet(exitIp);
    if (exitIp && exitSubnet && burnedSet.has(exitSubnet)) {
      return {
        slot,
        name,
        port,
        proxy: `socks5h://127.0.0.1:${port}`,
        healthy: false,
        exitIp,
        reason: `subnet_blacklisted:${exitSubnet}`
      };
    }
    let validatedServer = null;
    if (exitIp) {
      try {
        const { stdout: stOut } = await docker(['exec', name, 'nordvpn', 'status'], 10_000, { signal });
        const parsed = parseNordVpnStatus(stOut);
        if (parsed.hostname && (check.healthy || parsed.connected)) {
          validatedServer = await writePinnedServerAtomic(name, parsed.hostname, { signal });
          if (validatedServer) pinnedServerCache.set(slot, validatedServer);
        }
      } catch (err) {
        if (signal?.aborted) throw err;
      }
    }
    return {
      slot,
      name,
      port,
      proxy: `socks5h://127.0.0.1:${port}`,
      healthy: Boolean(check.healthy),
      exitIp,
      reason: check.reason || null,
      ...(validatedServer ? { server: validatedServer } : {})
    };
  }
  async function ensureContainer(slot, {
    tokenFile = process.env.NORDVPN_TOKEN_FILE,
    token,
    country = 'United_States',
    logger = () => {},
    readyTimeoutMs = 180_000,
    allowContainerCreate = defaultAllowContainerCreate,
    signal
  } = {}) {
    signal?.throwIfAborted();
    const name = containerName(slot), port = slotPort(slot);
    const status = await containerStatus(slot, { signal });
    signal?.throwIfAborted();
    if (status.exists && (!status.owned || !status.compatible)) {
      throw Object.assign(
        new Error(`VPN image migration required for ${name}; operator must replace it explicitly`),
        { code: 'VPN_IMAGE_MIGRATION_REQUIRED', reason: 'image_migration_required', slot, name, port }
      );
    }
    if (!status.exists) {
      // Legacy allow flags cannot authorize a new NordVPN fingerprint. Only an
      // operator can replace a missing slot after account-dashboard cleanup.
      throw Object.assign(
        new Error(`VPN container ${name} is missing; automatic creation is forbidden`),
        { code: 'VPN_CONTAINER_CREATE_FORBIDDEN', reason: 'container_not_found', slot, name, port }
      );
    }
    // Fail fast when Docker has already settled on unhealthy (not starting) rather than spinning 180s.
    if (status.running && status.healthStatus === 'unhealthy') {
      throw Object.assign(
        new Error(`VPN ${name} is unhealthy (container_not_healthy)`),
        {
          code: 'VPN_CONTAINER_UNHEALTHY',
          reason: 'container_not_healthy',
          healthStatus: status.healthStatus,
          slot,
          name,
          port
        }
      );
    }
    const coldStart = !status.running;
    if (coldStart) {
      // Host cap and persistent volume verification before starting
      await verifyPersistentVolumesExist(name);
      await verifyHostContainerCap(name, { signal });
      // Preserve the container identity, volumes and secret mount on cold recovery.
      await docker(['start', name], 30_000, { signal });
      invalidateHealthCache(slot);
    }
    const shouldWaitForReadiness = coldStart || status.healthStatus === 'starting';
    const deadline = now() + readyTimeoutMs;
    let attempt = 0;
    let sawStarting = status.healthStatus === 'starting';
    do {
      signal?.throwIfAborted();
      const check = await healthCheck(slot, { signal, force: attempt > 0 });
      attempt++;
      signal?.throwIfAborted();
      if (check.healthy) {
        logger(`VPN container ${name} ready on port ${port}`);
        return { name, port, proxy: `socks5h://127.0.0.1:${port}`, reused: status.exists, exitIp: check.exitIp };
      }
      if (check.healthStatus === 'starting') {
        sawStarting = true;
      }
      if (check.reason === 'container_not_running' || check.reason === 'image_migration_required') {
        throw Object.assign(
          new Error(`VPN ${name} not ready: ${check.reason}`),
          {
            code: check.reason === 'image_migration_required' ? 'VPN_IMAGE_MIGRATION_REQUIRED' : 'VPN_CONTAINER_NOT_RUNNING',
            reason: check.reason,
            slot,
            name,
            port
          }
        );
      }
      if (check.reason === 'ip_leak_detected') {
        throw Object.assign(
          new Error(`VPN ${name} exit IP leak detected`),
          { code: 'VPN_IP_LEAK_DETECTED', reason: 'ip_leak_detected', slot, name, port }
        );
      }
      if (!shouldWaitForReadiness) {
        const isUnhealthy = check.reason === 'container_not_healthy';
        throw Object.assign(
          new Error(`VPN ${name} not ready: ${check.reason || 'vpn_not_ready'}`),
          {
            code: isUnhealthy ? 'VPN_CONTAINER_UNHEALTHY' : 'VPN_NOT_READY',
            reason: check.reason || 'vpn_not_ready',
            healthStatus: check.healthStatus || status.healthStatus || null,
            slot,
            name,
            port
          }
        );
      }
      if (check.reason === 'container_not_healthy' && check.healthStatus === 'unhealthy' && (sawStarting || !coldStart)) {
        throw Object.assign(
          new Error(`VPN ${name} transitioned to unhealthy (container_not_healthy)`),
          {
            code: 'VPN_CONTAINER_UNHEALTHY',
            reason: 'container_not_healthy',
            healthStatus: 'unhealthy',
            slot,
            name,
            port
          }
        );
      }
      await abortable(() => wait(2000), signal);
    } while (now() < deadline);
    throw Object.assign(
      new Error(`VPN ${name} did not become healthy before readiness deadline`),
      { code: 'VPN_READINESS_TIMEOUT', reason: 'readiness_timeout', slot, name, port }
    );
  }
  async function destroyContainer(slot, options = {}) {
    invalidateHealthCache(slot);
    const status = await containerStatus(slot);
    if (!status.exists) return { removed: true, absent: true, name: status.name };
    // Even a known name is not proof of ownership. No automatic removal of legacy/unlabelled containers.
    if (!status.owned) throw new Error(`Refusing to remove unowned VPN container ${status.name}`);
    const waitMs = options.teardownWaitMs !== undefined
      ? options.teardownWaitMs
      : (this && typeof this.teardownWaitMs === 'number' ? this.teardownWaitMs : teardownWaitMs);
    if (status.running) {
      await docker(['exec', status.name, 'nordvpn', 'disconnect'], 15_000).catch(() => {});
      if (waitMs > 0) {
        await wait(waitMs);
        if (wait !== sleep && waitMs <= 500) {
          await new Promise(r => setTimeout(r, waitMs));
        }
      }
    }
    await docker(['rm', '-f', status.name]); // No -v: identity/session volumes intentionally survive.
    invalidateHealthCache(slot);
    return { removed: true, name: status.name };
  }
  async function getPinnedServer(slot, { signal, fresh = false } = {}) {
    slotPort(slot);
    signal?.throwIfAborted();
    if (!fresh && pinnedServerCache.has(slot)) {
      return pinnedServerCache.get(slot);
    }
    const name = containerName(slot);
    let server = null;
    try {
      const { stdout } = await docker(['exec', name, 'sh', '-c', 'cat /var/lib/nordvpn/yj-server 2>/dev/null || true'], 10_000, { signal });
      server = parseNordVpnHostname(stdout);
    } catch (err) {
      if (signal?.aborted) throw err;
    }
    if (!server) {
      try {
        const { stdout } = await docker(['exec', name, 'nordvpn', 'status'], 10_000, { signal });
        server = parseNordVpnHostname(stdout);
      } catch (err) {
        if (signal?.aborted) throw err;
      }
    }
    if (server) pinnedServerCache.set(slot, server);
    return server;
  }
  async function rotateContainerIp(slot, {
    blacklistedSubnets = [],
    burnedSubnets = [],
    activeSubnets = [],
    activeIps = [],
    activeServers = [],
    preferredCities = ['New_York', 'Los_Angeles', 'Chicago', 'Dallas', 'Miami', 'Atlanta', 'Seattle', 'Denver', 'Phoenix', 'Ashburn'],
    maxAttempts = 4,
    previousIp = null,
    tunnelPollTimeoutMs = 10_000,
    tunnelPollIntervalMs = 1_000,
    signal = null,
    logger = () => {}
  } = {}) {
    const name = containerName(slot);
    const port = slotPort(slot);
    signal?.throwIfAborted();
    const status = await containerStatus(slot, { signal });
    if (!status.exists || !status.running) {
      return { success: false, reason: 'container_not_running', name, slot, port };
    }
    const blacklisted = normalizeSubnetSet([...(blacklistedSubnets || []), ...(burnedSubnets || [])]);
    const active = normalizeSubnetSet(activeSubnets);
    const activeIpSet = new Set((activeIps || []).map(ip => String(ip || '').trim()).filter(Boolean));
    const activeServerSet = new Set((activeServers || []).map(parseNordVpnHostname).filter(Boolean));
    const previousPinned = await readPinnedFile(name, { signal });
    const serverIp = await getServerIp();
    const pollTimeoutMs = Math.max(0, Number.isFinite(Number(tunnelPollTimeoutMs)) ? Number(tunnelPollTimeoutMs) : 10_000);
    const pollIntervalMs = Math.max(100, Number.isFinite(Number(tunnelPollIntervalMs)) ? Number(tunnelPollIntervalMs) : 1_000);
    const maxPollAttempts = Math.max(1, Math.ceil(pollTimeoutMs / pollIntervalMs) + 1);
    let lastError = null;
    let newExitIp = null;
    let newSubnet = null;
    let providerRateLimited = false;

    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      signal?.throwIfAborted();
      invalidateHealthCache(slot);
      const city = preferredCities[(attempt + (Number.isInteger(slot) ? slot : 0)) % preferredCities.length];
      logger(`Rotating IP for slot ${slot} (${name}) to ${city} (attempt ${attempt + 1}/${maxAttempts})...`);
      try {
        await docker(['exec', name, 'nordvpn', 'connect', city], 25_000, { signal });
        invalidateHealthCache(slot);
        signal?.throwIfAborted();

        const pollDeadline = now() + pollTimeoutMs;
        let hostname = null;
        newExitIp = null;
        for (let pollAttempt = 0; pollAttempt < maxPollAttempts; pollAttempt++) {
          signal?.throwIfAborted();
          try {
            const { stdout: serverOut } = await docker(['exec', name, 'nordvpn', 'status'], 10_000, { signal });
            const parsedStatus = parseNordVpnStatus(serverOut);
            if (parsedStatus.hostname) hostname = parsedStatus.hostname;
          } catch (err) {
            if (signal?.aborted) throw err;
          }

          newExitIp = await getExitIp(port, { signal, perRequestTimeoutSec: 3, maxAttemptsPerService: 1 });
          if (newExitIp && (hostname || pollAttempt + 1 >= maxPollAttempts || now() >= pollDeadline)) {
            break;
          }
          if (pollAttempt + 1 >= maxPollAttempts || now() >= pollDeadline) {
            break;
          }
          const remainingMs = Math.max(0, pollDeadline - now());
          const stepWaitMs = Math.min(pollIntervalMs, remainingMs);
          if (stepWaitMs > 0) {
            await abortable(() => wait(stepWaitMs), signal);
          } else {
            await abortable(() => wait(pollIntervalMs), signal);
          }
        }

        if (!newExitIp) {
          lastError = 'proxy_unreachable_after_connect';
          continue;
        }
        if (serverIp && newExitIp === serverIp) {
          lastError = 'ip_leak_detected';
          continue;
        }
        newSubnet = normalizeSubnet(newExitIp);
        if (previousIp && newExitIp === previousIp) {
          lastError = 'ip_unchanged';
          continue;
        }
        if (activeIpSet.has(newExitIp)) {
          lastError = `exit_ip_in_use:${newExitIp}`;
          continue;
        }
        if (hostname && activeServerSet.has(hostname)) {
          lastError = `server_in_use:${hostname}`;
          continue;
        }
        if (blacklisted.has(newSubnet)) {
          lastError = `subnet_blacklisted:${newSubnet}`;
          continue;
        }
        if (active.has(newSubnet)) {
          lastError = `subnet_clustered:${newSubnet}`;
          continue;
        }
        if (hostname) {
          try {
            const written = await writePinnedServerAtomic(name, hostname, { signal });
            if (written) pinnedServerCache.set(slot, written);
          } catch (err) {
            if (signal?.aborted) throw err;
          }
        }

        return {
          success: true,
          slot,
          name,
          port,
          exitIp: newExitIp,
          subnet: `${newSubnet}.0/24`,
          server: hostname,
          city,
          attempt: attempt + 1
        };
      } catch (err) {
        if (signal?.aborted) throw err;
        lastError = err.message || 'docker_exec_failed';
        if (
          err.code === 'VPN_PROVIDER_RATE_LIMIT' ||
          err.code === 'VPN_PROVIDER_SESSION_LIMIT' ||
          (typeof lastError === 'string' && (lastError.includes('Too many connection attempts') || lastError.includes('Session Limit Reached')))
        ) {
          providerRateLimited = true;
          logger(`Rate limit detected from VPN provider (${lastError}); halting rotation early`);
          break;
        }
        await abortable(() => wait(1000), signal);
      }
    }
    if (!providerRateLimited) {
      try {
        const exitCheck = await getExitIp(port, { signal, perRequestTimeoutSec: 3, maxAttemptsPerService: 1 });
        if (!exitCheck && previousPinned) {
          await docker(['exec', name, 'nordvpn', 'connect', previousPinned.replace(/\.nordvpn\.com$/i, '')], 25_000, { signal }).catch(() => {});
        }
      } catch (err) {
        if (signal?.aborted) throw err;
      }
    }

    return {
      success: false,
      reason: lastError || 'rotation_exhausted',
      slot,
      name,
      port,
      exitIp: newExitIp,
      subnet: newSubnet ? `${newSubnet}.0/24` : null
    };
  }
  return {
    execCommand,
    containerStatus,
    getExitIp,
    getServerIp,
    getPinnedServer,
    healthCheck,
    invalidateHealthCache,
    ensureContainer,
    destroyContainer,
    rotateContainerIp,
    normalizeSubnet,
    isCompatibleVpnImage,
    testSocksProxy: async port => Boolean(await getExitIp(port)),
    verifyPersistentVolumesExist,
    verifyHostContainerCap,
    checkHostCapCompliance,
    reconnectContainer,
    setServerIp: ip => { cachedServerIp = (ip && isPublicIp(String(ip).trim())) ? String(ip).trim() : null; },
    getCachedServerIp: () => cachedServerIp,
    clearCachedServerIp: () => { cachedServerIp = null; }
  };
}
const runtime = createDockerRuntime();

/** All operations through one manager serialize allocation/removal so a slot is not reused mid-release. */
class VpnSlotManager {
  constructor({
    store,
    logger = () => {},
    runtime: suppliedRuntime = runtime,
    allowContainerCreate = false,
    teardownWaitMs = (process.env.NODE_ENV === 'test' || process.env.YJ_TEST_MODE === '1') ? 0 : 30000
  } = {}) {
    if (!store) throw new Error('VpnSlotManager requires a store');
    this.store = store;
    this.logger = logger;
    this.runtime = suppliedRuntime;
    this.allowContainerCreate = allowContainerCreate === true;
    this.teardownWaitMs = teardownWaitMs;
    this.pending = Promise.resolve();
    this.uniquenessPending = Promise.resolve();
    this.readers = new Set();
    this.routeFlights = new Map();
    this.slotWriters = new Map();
  }
  _withSlotWriter(slot, fn, signal) {
    signal?.throwIfAborted();
    const previous = this.slotWriters.get(slot) || Promise.resolve();
    const work = previous.catch(() => {}).then(() => { signal?.throwIfAborted(); return fn(); });
    const fence = work.catch(() => {}).finally(() => { if (this.slotWriters.get(slot) === fence) this.slotWriters.delete(slot); });
    this.slotWriters.set(slot, fence);
    // Cancellation abandons only the caller, never the active writer fence.
    return signal ? abortable(() => work, signal) : work;
  }
  async _waitSlotWriter(slot, signal) {
    while (this.slotWriters.has(slot)) await abortable(() => this.slotWriters.get(slot), signal);
    signal?.throwIfAborted();
  }
  _holdReader(slot, accountId) {
    let resolve;
    const held = new Promise(r => { resolve = r; });
    held.slot = slot;
    held.accountId = accountId;
    this.readers.add(held);
    let released = false;
    const release = () => {
      if (released) return;
      released = true;
      this.readers.delete(held);
      resolve();
    };
    release.held = held;
    return release;
  }
  async _waitSlotReaders(slot, except = null) {
    // Handoffs can install a successor reader while resolving the old hold.
    for (;;) {
      const slotReaders = [...this.readers].filter(r => r.slot === slot && r !== except?.held);
      if (!slotReaders.length) return;
      await Promise.all(slotReaders);
    }
  }
  _admit(fn) {
    const work = this.pending.then(fn);
    this.pending = work.catch(() => {});
    return work;
  }
  _admitUniqueness(fn, signal) {
    signal?.throwIfAborted();
    const runWork = () => {
      signal?.throwIfAborted();
      return fn();
    };
    const work = this.uniquenessPending.then(runWork);
    this.uniquenessPending = work.catch(() => {});
    // The public shared-flight waiter owns cancellation. Internal readiness
    // must follow real uniqueness work, even if a runtime ignores its signal,
    // or its enclosing writer/reader fences would be disposed prematurely.
    return work;
  }
  async _collectSlotObservation(slot, { signal, health = null } = {}) {
    signal?.throwIfAborted();
    let h = health;
    if (!h && typeof this.runtime.healthCheck === 'function') {
      h = await this.runtime.healthCheck(slot, { signal });
    }
    if (h?.reason === 'container_not_running' || h?.reason === 'docker_unavailable') {
      return null;
    }
    const exitIp = h?.exitIp || (typeof this.runtime.getExitIp === 'function' && !h ? await this.runtime.getExitIp(slotPort(slot), { signal }) : null);
    let server = null;
    if (typeof this.runtime.getPinnedServer === 'function') {
      server = parseNordVpnHostname(await this.runtime.getPinnedServer(slot, { signal, fresh: true }));
    }
    if (!exitIp && !server) return null;
    return {
      slot,
      exitIp: exitIp || null,
      subnet: normalizeSubnet(exitIp),
      server
    };
  }
  enforceSlotUniqueness(targetSlot, { signal, autoRotate = true, initialHealth = null, preparationRelease = null } = {}) {
    slotPort(targetSlot);
    return this._admitUniqueness(async () => {
      signal?.throwIfAborted();
      const own = await this._collectSlotObservation(targetSlot, { signal, health: initialHealth });
      if (!own) return { unique: true, rotated: false, health: initialHealth, conflicts: [] };

      const peerIndices = [];
      for (let s = 0; s < MAX_SLOTS; s++) {
        if (s !== targetSlot) peerIndices.push(s);
      }
      const peerObservations = await Promise.all(
        peerIndices.map(s => this._collectSlotObservation(s, { signal }))
      );
      const peers = peerObservations.filter(Boolean);

      const conflicts = [];
      for (const peer of peers) {
        if (own.server && peer.server && own.server === peer.server) {
          conflicts.push({ reason: 'duplicate_server', slot: targetSlot, peerSlot: peer.slot, server: own.server });
        }
        if (own.exitIp && peer.exitIp && own.exitIp === peer.exitIp) {
          conflicts.push({ reason: 'duplicate_exit_ip', slot: targetSlot, peerSlot: peer.slot, exitIp: own.exitIp });
        }
        if (own.subnet && peer.subnet && own.subnet === peer.subnet) {
          conflicts.push({ reason: 'shared_subnet', slot: targetSlot, peerSlot: peer.slot, subnet: own.subnet });
        }
      }

      if (conflicts.length === 0) {
        return { unique: true, rotated: false, health: initialHealth, server: own.server, conflicts: [] };
      }
      if (!autoRotate || typeof this.runtime.rotateContainerIp !== 'function') {
        return { unique: false, rotated: false, health: initialHealth, server: own.server, conflicts };
      }

      // A readiness writer already owns this slot; upgrade only its own hold.
      if (preparationRelease) await this._waitSlotReaders(targetSlot, preparationRelease);
      const rotate = preparationRelease ? this._rotate.bind(this) : this.rotateSlot.bind(this);
      const rot = await rotate(targetSlot, {
        signal,
        previousIp: own.exitIp,
        activeIps: peers.map(p => p.exitIp).filter(Boolean),
        activeServers: peers.map(p => p.server).filter(Boolean),
        activeSubnets: peers.map(p => p.exitIp).filter(Boolean)
      });
      if (!rot?.success) {
        throw Object.assign(
          new Error(`VPN uniqueness rotation failed on slot ${targetSlot}: ${rot?.reason || conflicts[0].reason}`),
          { code: 'VPN_UNIQUENESS_FAILED', slot: targetSlot, reason: rot?.reason || conflicts[0].reason, conflicts }
        );
      }
      const refreshedHealth = typeof this.runtime.healthCheck === 'function'
        ? await this.runtime.healthCheck(targetSlot, { signal, force: true })
        : { healthy: true, exitIp: rot.exitIp, port: slotPort(targetSlot) };
      if (!refreshedHealth?.healthy) {
        throw Object.assign(new Error('VPN route not ready after rotation'), { code: 'VPN_NOT_READY', slot: targetSlot });
      }
      return {
        unique: true,
        rotated: true,
        health: refreshedHealth,
        server: rot.server || null,
        conflicts: []
      };
    }, signal);
  }
  _exclusive(fn) {
    return this._admit(async () => {
      await Promise.all([...this.readers]);
      return fn();
    });
  }
  drainReaders(slot = null) {
    if (slot != null) {
      slotPort(slot);
      return this._waitSlotReaders(slot);
    }
    return Promise.all([...this.readers]);
  }
  async destroyContainer(slot, options = {}) {
    slotPort(slot);
    return this._withSlotWriter(slot, async () => {
      await this._waitSlotReaders(slot);
      return this.runtime.destroyContainer(slot, { teardownWaitMs: this.teardownWaitMs, ...options });
    }, options.signal);
  }
  async acquireReadRoute(accountId, { signal, allowFallback = false, burnedSubnets = null, force = false, timeoutSec, maxAttempts, overallTimeoutMs } = {}) {
    signal?.throwIfAborted();
    const id = normalizeAccountId(accountId);
    const resolvedBurned = burnedSubnets == null
      ? await abortable(() => this._readBurnedSubnets(), signal) : burnedSubnets;
    const burnedSet = normalizeSubnetSet(Array.isArray(resolvedBurned) ? resolvedBurned : []);
    const checkBurned = h => {
      if (!h || !h.healthy) return h;
      const ip = h.exitIp || h.ip;
      const subnet = ip ? normalizeSubnet(ip) : null;
      if (subnet && burnedSet.has(subnet)) {
        return {
          ...h,
          healthy: false,
          isolated: false,
          exitIp: null,
          ip: null,
          errorCode: 'VPN_SUBNET_BLACKLISTED',
          reason: 'subnet_blacklisted'
        };
      }
      return h;
    };
    // Select slot and incarnation in one authoritative snapshot. Never revive
    // an absent PG row from cached header state after an unmap.
    const readMapping = async () => {
      if (!this.store.pool?.query) {
        return { slots: normalizeVpnSlots(await this._rawSlots({ strict: true })), bindingId: null };
      }
      const { rows } = await this.store.pool.query(
        "SELECT account_id, slot_index, CASE WHEN source_json IS NOT NULL AND left(btrim(source_json, E' \\t\\r\\n\\f\\v'), 1) = '{' THEN NULLIF(btrim(COALESCE(source_json::jsonb->>'bindingId', ''), E' \\t\\r\\n\\f\\v'), '') ELSE NULL END AS binding_id FROM vpn_slots ORDER BY slot_index"
      );
      const slots = normalizeVpnSlots(Object.fromEntries(rows.map(r => [r.account_id, r.slot_index])));
      const rawBindingId = rows.find(r => r.account_id === id)?.binding_id;
      const bindingId = typeof rawBindingId === 'string' && rawBindingId.trim().length > 0 ? rawBindingId.trim() : null;
      if (Object.hasOwn(slots, id) && !bindingId) throw Object.assign(new Error('VPN binding missing'), { code: 'VPN_BINDING_CHANGED' });
      return { slots, bindingId };
    };
    let release, slot, bindingId, hasMappedSlot = false;
    const hold = async candidate => {
      while (this.slotWriters.has(candidate)) await this._waitSlotWriter(candidate, signal);
      signal?.throwIfAborted();
      release = this._holdReader(candidate, id);
    };
    const probe = async candidate => {
      signal?.throwIfAborted();
      // Keep a waiter on the actual health flight. A caller signal here would
      // detach this waiter before an already-running command has settled.
      const health = await this.runtime.healthCheck(candidate, { force, timeoutSec, maxAttempts, overallTimeoutMs });
      signal?.throwIfAborted();
      return checkBurned(health);
    };
    const admitted = this._admit(async () => {
      signal?.throwIfAborted();
      const selected = await readMapping();
      const { slots } = selected;
      bindingId = selected.bindingId;
      hasMappedSlot = Object.hasOwn(slots, id);
      slot = hasMappedSlot ? slots[id] : null;
      if (slot == null) {
        if (!allowFallback) throw Object.assign(new Error('VPN route absent'), { code: 'VPN_NOT_READY' });
        const used = new Set(Object.values(slots));
        const freeSlot = Array.from({ length: MAX_SLOTS }, (_, i) => i).find(i => !used.has(i));
        slot = freeSlot != null ? freeSlot : 0;
      }
      await hold(slot);
      // The writer may have removed or rebound the slot before our reader
      // counted. Validate under the hold, before any probe or route handoff.
      const current = await readMapping();
      if (current.slots[id] !== slots[id] || current.bindingId !== bindingId) {
        throw Object.assign(new Error('VPN binding changed during admission'), { code: 'VPN_BINDING_CHANGED', slot });
      }
    });
    const work = admitted.then(async () => {
      let health = await probe(slot);
      if (!health.healthy && allowFallback && !hasMappedSlot) {
        // Never wait to admit a fallback while holding a different slot.
        release();
        release = null;
        for (let s = 0; s < MAX_SLOTS; s++) {
          if (s === slot) continue;
          try {
            await this._admit(() => hold(s));
            const altHealth = await probe(s);
            if (altHealth.healthy) {
              slot = s;
              health = altHealth;
              break;
            }
          } catch { signal?.throwIfAborted(); }
          release?.();
          release = null;
        }
      }
      if (!health.healthy) {
        throw Object.assign(
          new Error(`VPN route not ready (${health.reason || 'vpn_not_ready'})`),
          {
            code: 'VPN_NOT_READY',
            ...(health.errorCode ? { errorCode: health.errorCode } : {}),
            reason: health.reason || 'vpn_not_ready',
            healthStatus: health.healthStatus || null,
            slot,
            name: health.name || containerName(slot)
          }
        );
      }
      return { ...health, slot, bindingId, proxy: `socks5h://127.0.0.1:${slotPort(slot)}`, release };
    });
    try {
      const route = await abortable(() => work, signal);
      signal?.throwIfAborted();
      return route; // Ownership transfers only if the caller receives the route.
    } catch (error) {
      // Reject the caller now; dispose its unclaimed fence on actual settlement.
      const dispose = () => release?.();
      work.then(dispose, dispose);
      throw error;
    }
  }
  async _rawSlots({ strict = false } = {}) {
    let rawSlots = null;
    if (typeof this.store.readVpnSlots === 'function') {
      try { rawSlots = await this.store.readVpnSlots(); } catch (error) { if (strict) throw error; }
    } else if (this.store.pool?.query) {
      try {
        const res = await this.store.pool.query('SELECT account_id, slot_index FROM vpn_slots ORDER BY slot_index');
        if (res?.rows && res.rows.length > 0) {
          rawSlots = Object.fromEntries(res.rows.map(r => [r.account_id, Number(r.slot_index)]));
        } else if (strict) {
          rawSlots = {};
        }
      } catch (error) { if (strict) throw error; }
    }
    if (!rawSlots) {
      const state = await this.store.load();
      rawSlots = state?.vpnSlots || {};
    }
    return rawSlots && typeof rawSlots === 'object' ? rawSlots : {};
  }
  async _slots() { return normalizeVpnSlots(await this._rawSlots()); }
  async _allocate(accountId, { signal, onlySelected = false } = {}) {
    signal?.throwIfAborted();
    const id = normalizeAccountId(accountId);
    let slot;
    await this.store.update(state => {
      signal?.throwIfAborted();
      slot = null;
      if (onlySelected && !occupiesActiveSlot((state.accounts || []).find(a => a?.id === id))) return state;
      state.vpnSlots ||= {};
      const normalizedSlots = {};
      const usedSlots = new Map();
      for (const [key, val] of Object.entries(state.vpnSlots)) {
        const normKey = normalizeAccountId(key);
        const normVal = normalizeSlotIndex(val);
        if (usedSlots.has(normVal)) {
          throw Object.assign(new Error('Duplicate VPN slots require reconciliation'), { code: 'VPN_MAPPING_CONFLICT' });
        }
        usedSlots.set(normVal, normKey);
        normalizedSlots[normKey] = normVal;
      }
      state.vpnSlots = normalizedSlots;
      if (Object.hasOwn(state.vpnSlots, id)) { slot = state.vpnSlots[id]; return state; }
      const used = new Set(Object.values(state.vpnSlots));
      // An unassigned fallback route can still own real I/O, even after its caller aborts.
      // Read the current holds inside this admission transaction, not before the store await.
      for (const reader of this.readers) used.add(reader.slot);
      slot = Array.from({ length: MAX_SLOTS }, (_, i) => i).find(i => !used.has(i));
      if (slot == null) {
        throw Object.assign(
          new Error('All five VPN slots are allocated; reconcile removed accounts first'),
          { code: 'VPN_SLOTS_EXHAUSTED' }
        );
      }
      state.vpnSlots[id] = slot;
      return state;
    });
    if (slot != null) this.runtime.invalidateHealthCache?.(slot);
    return slot;
  }
  allocate(accountId, options = {}) { return this._admit(() => this._allocate(accountId, options)); }
  _releaseOwner(account) {
    return account ? ['cookieFile', 'enabled', 'needsOwnerCaptcha', 'checkGeneration']
      .map(key => account[key] ?? null) : null;
  }
  async _captureReleaseBinding(id) {
    let binding;
    // Capture on invocation, before waiting for the process-local admission lane.
    // PgStore.update also serializes with the UI process's account transaction.
    await this.store.update(state => {
      const account = (state.accounts || []).find(item => item?.id === id);
      binding = {
        slot: Object.hasOwn(state.vpnSlots || {}, id) ? normalizeSlotIndex(state.vpnSlots[id]) : null,
        owner: this._releaseOwner(account),
        // Absent map: single-process legacy adapter. Empty map: a PG row without a proven incarnation.
        versioned: Object.hasOwn(state, 'vpnBindingIds'),
        incarnation: Object.hasOwn(state.vpnBindingIds || {}, id) ? state.vpnBindingIds[id] : null
      };
      return state;
    });
    return binding;
  }
  async _release(accountId, { destroyContainer: shouldDestroy = false } = {}, binding = null) {
    const id = normalizeAccountId(accountId);
    binding ||= await this._captureReleaseBinding(id);
    const slot = binding.slot;
    if (slot == null) return null;
    const raw = await this._rawSlots({ strict: true });
    if (!Object.hasOwn(raw, id) || Number(raw[id]) !== slot) return slot;
    return this._withSlotWriter(slot, async () => {
      await this._waitSlotReaders(slot);
      let released = false;
      // Recheck the exact binding in the same cross-process transaction that
      // removes it. A late release cannot adopt a newer account generation.
      const owns = state => {
        const slots = state.vpnSlots || {};
        if (!Object.hasOwn(slots, id) || slots[id] !== slot) return false;
        if (binding.versioned || Object.hasOwn(state, 'vpnBindingIds')) {
          if (!binding.versioned || !binding.incarnation || !Object.hasOwn(state.vpnBindingIds || {}, id) ||
              state.vpnBindingIds[id] !== binding.incarnation) return false;
        }
        const owner = this._releaseOwner((state.accounts || []).find(item => item?.id === id));
        // An account deletion still permits cleanup; a new/re-enabled owner does not.
        return !owner || Boolean(binding.owner && owner.every((value, index) => value === binding.owner[index]));
      };
      const remove = state => { delete state.vpnSlots[id]; released = true; return state; };
      if (shouldDestroy === true) {
        // Reuse the existing native async repository transaction; update()
        // mutators must remain synchronous. Never destroy outside a DB fence.
        if (typeof this.store.importTransaction !== 'function') {
          // Stale requests are harmless even for stores lacking this capability.
          const state = await this.store.load();
          if (!owns(state)) return slot;
          throw Object.assign(new Error('VPN destruction requires a native transaction'), { code: 'VPN_DESTRUCTION_REQUIRES_TRANSACTION' });
        }
        await this.store.importTransaction(async repo => {
          const state = await repo.header();
          if (!owns(state)) return;
          if (!Object.entries(state.vpnSlots).some(([other, value]) => other !== id && Number(value) === slot)) {
            const result = await this.runtime.destroyContainer(slot, { teardownWaitMs: this.teardownWaitMs });
            if (!result.removed) throw new Error('Failed to remove VPN container; reservation retained');
          }
          await repo.saveHeader(remove(state));
        });
      } else {
        await this.store.update(state => owns(state) ? remove(state) : state);
      }
      if (released) {
        this.runtime.invalidateHealthCache?.(slot);
        this.logger(`Released VPN slot ${slot}`);
      }
      return slot;
    });
  }
  release(accountId, options = {}) {
    const id = normalizeAccountId(accountId);
    const binding = this._captureReleaseBinding(id);
    binding.catch(() => {}); // Admission can be delayed; observe capture rejection now.
    return this._admit(async () => this._release(id, options, await binding));
  }
  /** Defaults to a read-only plan. Apply explicitly at startup/account-set replacement. */
  reconcile({ accountIds, dryRun = true } = {}) {
    return this._admit(async () => {
      const accounts = typeof this.store.section === 'function'
        ? await this.store.section('accounts')
        : (await this.store.load())?.accounts;
      const accountList = Array.isArray(accounts) ? accounts : [];
      const requested = accountIds == null ? null : new Set(accountIds.map(normalizeAccountId));
      // A selection hint may narrow eligible inventory; it cannot authorize release or activation.
      const active = new Set(accountList.filter(occupiesActiveSlot).map(a => normalizeAccountId(a.id))
        .filter(id => !requested || requested.has(id)));
      const rawSlots = await this._rawSlots({ strict: true });
      const retained = [], conflicts = [], allocated = [];
      const seen = new Map();
      for (const [accountId, slot] of Object.entries(rawSlots)) {
        let normId;
        try {
          normId = normalizeAccountId(accountId);
        } catch {
          conflicts.push({ accountId, slot, reason: 'invalid_account_id' });
          continue;
        }
        if (!Number.isInteger(slot) || slot < 0 || slot >= MAX_SLOTS) {
          conflicts.push({ accountId: normId, slot, reason: 'invalid_slot' });
        } else if (seen.has(slot)) {
          conflicts.push({ accountId: normId, slot, conflictingAccount: seen.get(slot), reason: 'duplicate_slot' });
        } else {
          seen.set(slot, normId);
          if (!active.has(normId)) retained.push({ accountId: normId, slot });
        }
      }
      if (!dryRun && conflicts.length) {
        throw Object.assign(new Error('Unsafe VPN mappings require operator repair'), { code: 'VPN_MAPPING_CONFLICT', conflicts });
      }
      if (!dryRun) {
        // Even absence from inventory is not a worker or session drain receipt.
        const currentSlots = normalizeVpnSlots(await this._rawSlots({ strict: true }));
        const used = new Set(Object.values(currentSlots));
        for (const accountId of active) {
          if (!Object.hasOwn(currentSlots, accountId) && used.size < MAX_SLOTS) {
            const freeSlot = Array.from({ length: MAX_SLOTS }, (_, i) => i).find(i => !used.has(i));
            if (freeSlot != null) {
              const assigned = await this._allocate(accountId, { onlySelected: true });
              if (assigned == null) continue;
              this.runtime.invalidateHealthCache?.(assigned);
              used.add(assigned);
              allocated.push({ accountId, slot: assigned });
            }
          }
        }
      }
      return { dryRun, stale: [], conflicts, released: [], retained, allocated };
    });
  }
  async validateRoute(accountId, { signal } = {}) {
    signal?.throwIfAborted();
    const id = normalizeAccountId(accountId);
    const slots = await this._slots();
    if (!Object.hasOwn(slots, id)) {
      return { valid: false, reason: 'no_slot_allocated', accountId: id, slot: null };
    }
    const slot = slots[id];
    slotPort(slot);
    const health = await this.runtime.healthCheck(slot, { signal });
    return {
      valid: Boolean(health.healthy),
      accountId: id,
      slot,
      port: slotPort(slot),
      proxy: `socks5h://127.0.0.1:${slotPort(slot)}`,
      ...health
    };
  }
  async validateRoutes({ accountIds, signal, autoRotate = true } = {}) {
    signal?.throwIfAborted();
    const checkCrossSlot = typeof this.runtime.rotateContainerIp === 'function' || typeof this.runtime.getPinnedServer === 'function';
    const runValidation = async () => {
      signal?.throwIfAborted();
      const slots = await this._slots();
      const targetIds = accountIds ? accountIds.map(normalizeAccountId) : Object.keys(slots);
      targetIds.sort((a, b) => (slots[a] ?? MAX_SLOTS) - (slots[b] ?? MAX_SLOTS));
      const results = {};
      const conflicts = [];
      let allValid = true;
      const seenServers = new Map();
      const seenIps = new Map();
      const seenSubnets = new Map();

      for (const id of targetIds) {
        signal?.throwIfAborted();
        let res = await this.validateRoute(id, { signal });
        results[id] = res;
        if (!res.valid) {
          allValid = false;
          continue;
        }
        if (!checkCrossSlot) continue;

        let server = typeof this.runtime.getPinnedServer === 'function'
          ? parseNordVpnHostname(await this.runtime.getPinnedServer(res.slot, { signal, fresh: true }))
          : null;
        let exitIp = res.exitIp || null;
        let subnet = normalizeSubnet(exitIp);

        const hasCollision = () => (
          (server && seenServers.has(server)) ||
          (exitIp && seenIps.has(exitIp)) ||
          (subnet && seenSubnets.has(subnet))
        );

        if (hasCollision() && autoRotate && typeof this.runtime.rotateContainerIp === 'function') {
          const rot = await this.rotateSlot(res.slot, {
            signal,
            previousIp: exitIp
          });
          if (rot?.success) {
            if (typeof this.runtime.invalidateHealthCache === 'function') {
              this.runtime.invalidateHealthCache(res.slot);
            }
            res = await this.validateRoute(id, { signal });
            results[id] = res;
            exitIp = res.exitIp || rot.exitIp || null;
            subnet = normalizeSubnet(exitIp);
            server = rot.server || (typeof this.runtime.getPinnedServer === 'function'
              ? parseNordVpnHostname(await this.runtime.getPinnedServer(res.slot, { signal, fresh: true }))
              : null);
          }
        }

        const routeConflicts = [];
        if (server && seenServers.has(server)) {
          routeConflicts.push({ reason: 'duplicate_server', accountId: id, slot: res.slot, peerSlot: seenServers.get(server), server });
        }
        if (exitIp && seenIps.has(exitIp)) {
          routeConflicts.push({ reason: 'duplicate_exit_ip', accountId: id, slot: res.slot, peerSlot: seenIps.get(exitIp), exitIp });
        }
        if (subnet && seenSubnets.has(subnet)) {
          routeConflicts.push({ reason: 'shared_subnet', accountId: id, slot: res.slot, peerSlot: seenSubnets.get(subnet), subnet });
        }

        if (routeConflicts.length > 0 || !res.valid) {
          allValid = false;
          results[id] = {
            ...res,
            valid: false,
            server,
            conflicts: routeConflicts,
            ...(routeConflicts[0]?.reason ? { reason: routeConflicts[0].reason } : {})
          };
          conflicts.push(...routeConflicts);
        } else {
          results[id] = { ...res, ...(server ? { server } : {}) };
          if (server) seenServers.set(server, res.slot);
          if (exitIp) seenIps.set(exitIp, res.slot);
          if (subnet) seenSubnets.set(subnet, res.slot);
        }
      }
      return { valid: allValid, routes: results, conflicts };
    };
    return checkCrossSlot ? this._admitUniqueness(runValidation, signal) : runValidation();
  }
  async _readBurnedSubnets() {
    if (typeof this.store.readBurnedSubnets === 'function') {
      try {
        const list = await this.store.readBurnedSubnets();
        if (Array.isArray(list)) return list.map(e => (typeof e === 'string' ? e : e?.subnet)).filter(Boolean);
      } catch {}
    }
    if (this.store.pool?.query) {
      try {
        const res = await this.store.pool.query('SELECT subnet FROM burned_subnets ORDER BY position ASC, subnet ASC');
        if (Array.isArray(res?.rows)) return res.rows.map(r => r.subnet).filter(Boolean);
      } catch {}
    }
    try {
      const state = await this.store.load();
      return (state?.burnedSubnets || []).map(e => (typeof e === 'string' ? e : e?.subnet)).filter(Boolean);
    } catch {
      return [];
    }
  }
  async reconnectSlot(slot, options = {}) {
    slotPort(slot);
    options.signal?.throwIfAborted();
    return this._withSlotWriter(slot, async () => {
      await this._waitSlotReaders(slot);
      options.signal?.throwIfAborted();
      const burnedSubnets = (options.burnedSubnets == null && options.blacklistedSubnets == null)
        ? await this._readBurnedSubnets()
        : options.burnedSubnets;
      this.runtime.invalidateHealthCache?.(slot);
      const result = await this.runtime.reconnectContainer(slot, { ...options, ...(burnedSubnets ? { burnedSubnets } : {}) });
      this.runtime.invalidateHealthCache?.(slot);
      return result;
    }, options.signal);
  }
  async reconnectAccount(accountId, options = {}) {
    const id = normalizeAccountId(accountId);
    const slot = await this.getSlot(id);
    if (slot == null) {
      throw Object.assign(new Error(`No VPN slot allocated for account ${id}`), { code: 'VPN_NOT_READY' });
    }
    return this.reconnectSlot(slot, options);
  }
  async getSlot(accountId) {
    const slots = await this._slots();
    const slot = Object.hasOwn(slots, accountId) ? slots[accountId] : null;
    if (slot != null) slotPort(slot);
    return slot;
  }
  async getPort(accountId) { const slot = await this.getSlot(accountId); return slot == null ? null : slotPort(slot); }
  async getProxy(accountId) { const port = await this.getPort(accountId); return port == null ? null : `socks5h://127.0.0.1:${port}`; }
  async _ensure(accountId, options = {}, prepare = null) {
    options.signal?.throwIfAborted();
    const id = normalizeAccountId(accountId);
    let slot;
    let releaseTempReader = null;
    let preparation;
    const runEnsure = async () => {
      options.signal?.throwIfAborted();
      const allowContainerCreate = options.allowContainerCreate !== undefined
        ? options.allowContainerCreate === true
        : this.allowContainerCreate === true;
      const result = await this.runtime.ensureContainer(slot, { ...options, allowContainerCreate, logger: this.logger });
      options.signal?.throwIfAborted();
      return { ...result, slot };
    };
    const admission = this._admit(async () => {
      options.signal?.throwIfAborted();
      let accountsList, tgUsers;
      if (typeof this.store.section === 'function') {
        const [secAccounts, secUi] = await Promise.all([
          this.store.section('accounts'),
          this.store.section('telegramUi')
        ]);
        accountsList = Array.isArray(secAccounts) ? secAccounts : [];
        tgUsers = secUi?.users || {};
      } else {
        const state = await this.store.load();
        accountsList = state.accounts || [];
        tgUsers = state.telegramUi?.users || {};
      }
      const account = accountsList.find(item => item?.id === id);
      const draft = Object.values(tgUsers).some(user => user?.draft?.id === id);
      if (!account || account.enabled !== true || account.draft === true || draft) {
        throw Object.assign(new Error('VPN dedicated route requires an enabled account'), { code: 'VPN_ACCOUNT_DISABLED' });
      }
      slot = await this._allocate(id, options);
      if (prepare) {
        let entered, failed;
        const acquired = new Promise((resolve, reject) => { entered = resolve; failed = reject; });
        // Queue in order before adding a readiness reader: an earlier writer
        // must never wait on a reader whose preparation is queued behind it.
        preparation = this._withSlotWriter(slot, async () => {
          options.signal?.throwIfAborted();
          releaseTempReader = this._holdReader(slot, id);
          entered();
          let transferred = false;
          try {
            const result = await prepare(runEnsure, releaseTempReader);
            options.signal?.throwIfAborted();
            transferred = true;
            return { ...result, preparationRelease: releaseTempReader };
          } finally {
            // Caller cancellation cannot release the actual writer's hold.
            if (!transferred) releaseTempReader();
          }
        });
        preparation.catch(failed);
        // Keep mapping admission until the writer installs its reader. A queued
        // release cannot erase ownership in the writer-to-reader handoff gap.
        await acquired;
      } else {
        await this._waitSlotWriter(slot, options.signal);
        releaseTempReader = this._holdReader(slot, id);
      }
    });
    // The shared flight cancels callers independently. Follow actual preparation
    // to settlement so a completed hold always reaches its transfer/disposer.
    await (prepare ? admission : abortable(() => admission, options.signal)).catch(err => {
      if (!prepare) releaseTempReader?.();
      throw err;
    });
    if (prepare) return preparation;
    try {
      return await runEnsure();
    } finally {
      releaseTempReader?.();
    }
  }
  ensure(accountId, options = {}) {
    options.signal?.throwIfAborted();
    return abortable(async () => {
      await Promise.resolve();
      options.signal?.throwIfAborted();
      return this._ensure(accountId, options);
    }, options.signal);
  }
  acquireRoute(accountId, options = {}) {
    options.signal?.throwIfAborted();
    const id = normalizeAccountId(accountId);
    return (async () => {
      const outcome = await joinRefcountedFlight(
        this.routeFlights,
        id,
        async sharedSignal => {
          const flightOptions = { ...options, signal: sharedSignal };
          return this._ensure(id, flightOptions, async (runEnsure, preparationRelease) => {
          let result;
          let health;
          try {
            result = await runEnsure();
            sharedSignal.throwIfAborted();
            health = await this.runtime.healthCheck(result.slot, { signal: sharedSignal });
          } catch (err) {
            if (sharedSignal.aborted) throw err;
            if (err?.reason === 'proxy_unreachable' && Number.isInteger(err?.slot) && typeof this.runtime.reconnectContainer === 'function') {
              await this._waitSlotReaders(err.slot, preparationRelease);
              sharedSignal.throwIfAborted();
              this.logger(`Transient SOCKS/TCP disconnect on slot ${err.slot}; attempting in-place tunnel refresh...`);
              const burnedSubnets = await this._readBurnedSubnets();
              const rec = await this.runtime.reconnectContainer(err.slot, { burnedSubnets, signal: sharedSignal });
              if (rec?.healthy) {
                result = { name: rec.name, port: rec.port, proxy: rec.proxy, reused: true, exitIp: rec.exitIp, slot: err.slot };
                health = rec;
              } else {
                const isUnhealthy = rec?.reason === 'container_not_healthy';
                throw Object.assign(
                  new Error(isUnhealthy ? `VPN container unhealthy (${rec?.reason})` : `VPN route not ready (${rec?.reason || err.reason})`),
                  {
                    code: isUnhealthy ? 'VPN_CONTAINER_UNHEALTHY' : 'VPN_NOT_READY',
                    reason: rec?.reason || err.reason,
                    slot: err.slot,
                    name: rec?.name || err.name
                  }
                );
              }
            } else {
              throw err;
            }
          }
          sharedSignal.throwIfAborted();
          if (!health?.healthy && health?.reason === 'proxy_unreachable') {
            try {
              await this._waitSlotReaders(result.slot, preparationRelease);
              sharedSignal.throwIfAborted();
              this.logger(`Transient SOCKS/TCP disconnect on slot ${result.slot}; attempting in-place tunnel refresh...`);
              const burnedSubnets = await this._readBurnedSubnets();
              const rec = await this.runtime.reconnectContainer(result.slot, { burnedSubnets, signal: sharedSignal });
              if (rec.healthy) {
                health = rec;
              }
            } catch (err) {
              if (sharedSignal.aborted) throw err;
            }
          }
          if (!health?.healthy) {
            const isContainerUnhealthy = health?.reason === 'container_not_healthy' || health?.healthStatus === 'unhealthy';
            throw Object.assign(
              new Error(isContainerUnhealthy
                ? `VPN container unhealthy (${health?.reason || 'container_not_healthy'})`
                : `VPN route not ready (${health?.reason || 'vpn_not_ready'})`),
              {
                code: isContainerUnhealthy ? 'VPN_CONTAINER_UNHEALTHY' : 'VPN_NOT_READY',
                reason: health?.reason || 'vpn_not_ready',
                healthStatus: health?.healthStatus || null,
                slot: result.slot,
                name: health?.name || result.name || containerName(result.slot)
              }
            );
          }
          if (typeof this.runtime.rotateContainerIp === 'function' || typeof this.runtime.getPinnedServer === 'function') {
            const unique = await this.enforceSlotUniqueness(result.slot, {
              signal: sharedSignal,
              autoRotate: options.autoRotate !== false,
              initialHealth: health,
              preparationRelease
            });
            if (unique?.rotated && unique.health?.healthy) {
              health = unique.health;
            }
          }
          const slots = await this._slots();
          if (slots[id] !== result.slot) throw Object.assign(new Error('VPN mapping changed during readiness'), { code: 'VPN_MAPPING_CHANGED' });
          const rawBinding = this.store.pool?.query ? (await this.store.pool.query("SELECT CASE WHEN source_json IS NOT NULL AND left(btrim(source_json, E' \\t\\r\\n\\f\\v'), 1) = '{' THEN NULLIF(btrim(COALESCE(source_json::jsonb->>'bindingId', ''), E' \\t\\r\\n\\f\\v'), '') ELSE NULL END AS id FROM vpn_slots WHERE account_id=$1 AND slot_index=$2",[id,result.slot])).rows[0]?.id : null;
          const binding = typeof rawBinding === 'string' && rawBinding.trim().length > 0 ? rawBinding.trim() : null;
          return { ...result, ...health, healthy: true, slot: result.slot, bindingId: binding };
          });
        },
        { signal: options.signal,
          mapResult: value => {
            options.signal?.throwIfAborted();
            const { preparationRelease, ...route } = value;
            return { ...route, proxy: `socks5h://127.0.0.1:${slotPort(route.slot)}`, release: this._holdReader(route.slot, id) };
          },
          disposeResult: value => value.preparationRelease?.()
        }
      );
      return outcome;
    })();
  }
  /** Serialize Main's existing account policy mutation with mapping writers. */
  withMappingMutation(mutator) {
    if (typeof mutator !== 'function') throw new TypeError('withMappingMutation requires a function');
    return this._admit(() => this.store.update(mutator));
  }
  async health(accountId, { signal } = {}) {
    signal?.throwIfAborted();
    const slot = await this.getSlot(accountId);
    signal?.throwIfAborted();
    if (slot == null) return { healthy: false, reason: 'no_slot_allocated' };
    const check = await this.runtime.healthCheck(slot, { signal });
    return { ...check, slot };
  }
  async _rotate(slot, { previousIp, signal, ...options } = {}) {
    slotPort(slot);
    signal?.throwIfAborted();
    const blacklistedSubnets = await this._readBurnedSubnets();
    signal?.throwIfAborted();
    const activeSubnets = [];
    const activeIps = [];
    const activeServers = [];
    const peerIndices = [];
    for (let s = 0; s < MAX_SLOTS; s++) {
      if (s !== slot) peerIndices.push(s);
    }
    const [peerObservations, ownObs] = await Promise.all([
      Promise.all(peerIndices.map(s => this._collectSlotObservation(s, { signal }))),
      previousIp ? Promise.resolve(null) : this._collectSlotObservation(slot, { signal })
    ]);
    for (const obs of peerObservations) {
      if (obs?.exitIp) {
        activeSubnets.push(obs.exitIp);
        activeIps.push(obs.exitIp);
      }
      if (obs?.server) activeServers.push(obs.server);
    }
    const currentIp = previousIp || ownObs?.exitIp || null;
    this.runtime.invalidateHealthCache?.(slot);
    const result = await this.runtime.rotateContainerIp(slot, {
      blacklistedSubnets,
      activeSubnets,
      activeIps,
      activeServers,
      previousIp: currentIp,
      signal,
      logger: this.logger,
      ...options
    });
    this.runtime.invalidateHealthCache?.(slot);
    return result;
  }
  async rotateSlot(slot, options = {}) {
    slotPort(slot);
    options.signal?.throwIfAborted();
    return this._withSlotWriter(slot, async () => {
      await this._waitSlotReaders(slot);
      options.signal?.throwIfAborted();
      return this._rotate(slot, options);
    }, options.signal);
  }
  async rotateAccount(accountId, options = {}) {
    const slot = await this.getSlot(accountId);
    if (slot == null) return { success: false, reason: 'no_slot_allocated' };
    return this.rotateSlot(slot, options);
  }
  async rotate(accountIdOrSlot, options = {}) {
    if (Number.isInteger(accountIdOrSlot)) {
      return this.rotateSlot(accountIdOrSlot, options);
    }
    return this.rotateAccount(accountIdOrSlot, options);
  }
}
module.exports = {
  VpnSlotManager,
  DockerVpnManager: VpnSlotManager,
  createDockerRuntime,
  validateTokenFile,
  isCompatibleVpnImage,
  ...runtime,
  slotPort,
  containerName,
  BASE_PORT,
  MAX_SLOTS,
  MAX_HOST_NORDVPN_CONTAINERS,
  CONTAINER_PREFIX,
  VPN_IMAGE,
  PINNED_VPN_IMAGE,
  DEFAULT_VPN_VERSION,
  NORDVPN_VERSION: DEFAULT_VPN_VERSION,
  EXIT_IP_SERVICES,
  normalizeSlotIndex,
  normalizeVpnSlots,
  isNordVpnClientContainer,
  verifyPersistentVolumesExist: runtime.verifyPersistentVolumesExist,
  verifyHostContainerCap: runtime.verifyHostContainerCap,
  checkHostCapCompliance: runtime.checkHostCapCompliance,
  reconnectContainer: runtime.reconnectContainer
};

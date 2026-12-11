'use strict';

const path = require('node:path');

const { PgStore } = require('./pgStore');
const { AuthorizationGate } = require('./auth');
const { parseCsv } = require('./csv');
const { Queue, CycleState, hash } = require('./queue');
const scheduling = require('./scheduling');
const { projectStatus } = require('./status');
const { AccountManager, CookieStore, accountRecord } = require('./accounts');
const { SettingsManager } = require('./settings');
const { ForensicLogger, normalizeSubnet, SEVEN_DAYS_MS } = require('./forensicLogger');
const { sanitizeError } = require('./structuredLogger');

const VALID_PROCESS_ROLES = Object.freeze(['engine', 'ui', 'monolith']);
const ROLE_SET = new Set(VALID_PROCESS_ROLES);

function getTelegramModule() {
  return require('./telegram');
}

function resolveProcessRole(explicitRole, env = process.env) {
  const raw = explicitRole ?? env.YJ_PROCESS_ROLE ?? 'monolith';
  const normalized = String(raw).trim().toLowerCase();
  if (!ROLE_SET.has(normalized)) {
    throw Object.assign(new Error(`Invalid YJ_PROCESS_ROLE: ${raw}`), {
      code: 'INVALID_PROCESS_ROLE',
      role: String(raw)
    });
  }
  return normalized;
}

function parseIdList(val) {
  if (!val) return [];
  return String(val).split(/[,\s]+/).map(item => item.trim()).filter(Boolean);
}

function hydrateEnvFromFile(envFile = process.env.BOT_ENV_FILE, targetEnv = process.env) {
  if (!envFile || typeof envFile !== 'string') return {};
  const { loadLocalEnv } = require('./env');
  const loaded = loadLocalEnv(envFile);
  for (const [key, value] of Object.entries(loaded)) {
    if (targetEnv[key] === undefined) {
      targetEnv[key] = value;
    }
  }
  return loaded;
}

function buildAuthFromEnv(env = process.env) {
  const allowedUserIds = Array.from(new Set([
    ...parseIdList(env.BOT_OWNER_ID),
    ...parseIdList(env.BOT_ALLOWED_USER_IDS || env.BOT_ALLOWED_USERS)
  ]));
  const allowedChatIds = Array.from(new Set([
    ...parseIdList(env.BOT_OWNER_CHAT_ID),
    ...parseIdList(env.BOT_ALLOWED_CHAT_IDS)
  ]));
  return {
    allowedUserIds: allowedUserIds.length ? allowedUserIds : ['__bot_unconfigured__'],
    allowedChatIds: allowedChatIds.length ? allowedChatIds : ['__bot_unconfigured__']
  };
}

function assertValidEnvForRole(role, env) {
  const normalizedRole = resolveProcessRole(role);
  const { assertValidEnv, config } = require('./env');
  const resolvedEnv = env || config(process.env.BOT_ENV_FILE || undefined);
  const requiredKeys = normalizedRole === 'engine'
    ? ['BOT_OWNER_ID', 'BOT_OWNER_CHAT_ID', 'BOT_DATA_DIR']
    : ['TELEGRAM_BOT_TOKEN', 'BOT_OWNER_ID', 'BOT_OWNER_CHAT_ID', 'BOT_DATA_DIR'];
  return assertValidEnv(resolvedEnv, {
    isProduction: (resolvedEnv.NODE_ENV || process.env.NODE_ENV) === 'production',
    requiredKeys
  });
}

// Composition only: runner/engineMain/uiMain own role lifecycles.
// All mutable scheduling/quota configuration is read from the same durable store.
function createBot({ dataDir = process.env.BOT_DATA_DIR || path.join(process.cwd(), 'data'), ...options } = {}) {
  const configuredAccounts = (options.accounts || []).map(account => typeof account === 'string' ? accountRecord({ id: account }) : accountRecord(account));
  const initialState = {
    items: [], cycle: { state: 'stopped', runId: null }, accounts: configuredAccounts, settings: options.settings || {},
    burnedSubnets: [], forensicLogs: []
  };
  const backend = options.storageBackend || process.env.STORAGE_BACKEND || 'postgres';
  if (backend !== 'postgres') throw Object.assign(new Error('PostgreSQL is the only operational backend'), { code: 'POSTGRES_ONLY_BACKEND_REQUIRED' });
  if (options.store && options.store.isPostgres !== true) throw Object.assign(new Error('Injected store must be PostgreSQL-backed'), { code: 'POSTGRES_ONLY_STORE_REQUIRED' });
  const role = resolveProcessRole(options.role);
  const store = options.store || new PgStore({
    dataDir,
    initial: initialState,
    pool: options.pgPool,
    pgConfig: options.pgConfig,
    readOnly: options.readOnly,
    role,
    ...(options.minSchemaVersion !== undefined ? { minSchemaVersion: options.minSchemaVersion } : {}),
    ...(options.requiredTables !== undefined ? { requiredTables: options.requiredTables } : {}),
    ...(options.verifySchemaOnly !== undefined ? { verifySchemaOnly: options.verifySchemaOnly } : {}),
    logger: options.logger
  });
  const auth = options.auth || { allowedUserIds: ['__bot_unconfigured__'], allowedChatIds: ['__bot_unconfigured__'] };
  const forensicLogger = options.forensicLogger || new ForensicLogger({ store, dataDir, clock: options.clock });
  const { TelegramTransport } = getTelegramModule();
  return {
    role,
    store,
    queue: new Queue(store),
    cycle: new CycleState(store),
    accounts: new AccountManager(store, options.accountLifecycle),
    settings: new SettingsManager(store),
    cookies: new CookieStore(dataDir),
    transport: new TelegramTransport(options.telegram),
    auth: new AuthorizationGate(auth),
    forensicLogger,
    prepareCycle: options.prepareCycle || options.prepareWorkers || null,
    prepareWorkers: options.prepareWorkers || options.prepareCycle || null,
    drainWorkers: options.drainWorkers || null
  };
}

async function startByRole(options = {}) {
  const role = resolveProcessRole(options.role);
  if (options.hydrateEnv !== false && process.env.BOT_ENV_FILE) {
    hydrateEnvFromFile(process.env.BOT_ENV_FILE);
  }
  if (role === 'engine') {
    const engineMain = require('./engineMain');
    return (engineMain.startEngine || engineMain.runEngine)(options);
  }
  if (role === 'ui') {
    const uiMain = require('./uiMain');
    const launcher = uiMain.startUi || uiMain.runUi || uiMain.run;
    if (typeof launcher !== 'function') {
      throw Object.assign(new Error('uiMain module must export startUi/runUi/run'), { code: 'UI_MAIN_INVALID_EXPORT' });
    }
    return launcher(options);
  }
  return require('./runner').run({ ...options, role: 'monolith' });
}

async function runByRole(options = {}) {
  const role = resolveProcessRole(options.role);
  const runtime = await startByRole({ ...options, role });
  if (options.waitForExit !== false && runtime && typeof runtime.wait === 'function') {
    return runtime.wait();
  }
  return runtime;
}

const exportsObject = {
  createBot,
  VALID_PROCESS_ROLES,
  resolveProcessRole,
  hydrateEnvFromFile,
  buildAuthFromEnv,
  assertValidEnvForRole,
  startByRole,
  runByRole,
  PgStore,
  AuthorizationGate,
  parseCsv,
  Queue,
  CycleState,
  hash,
  ...scheduling,
  projectStatus,
  ForensicLogger,
  normalizeSubnet,
  SEVEN_DAYS_MS,
  ...require('./accounts'),
  ...require('./settings')
};

for (const symbol of ['TelegramTransport', 'BUTTONS', 'formatStatus']) {
  Object.defineProperty(exportsObject, symbol, {
    enumerable: true,
    configurable: true,
    get() {
      return getTelegramModule()[symbol];
    }
  });
}

module.exports = exportsObject;

if (require.main === module) {
  try {
    const role = resolveProcessRole(process.env.YJ_PROCESS_ROLE);
    if (process.env.BOT_ENV_FILE) hydrateEnvFromFile(process.env.BOT_ENV_FILE);
    assertValidEnvForRole(role);
    runByRole({ role, registerSignalHandlers: true }).catch(error => {
      console.error(sanitizeError(error) || 'Runner startup failed');
      process.exitCode = 1;
    });
  } catch (error) {
    console.error(sanitizeError(error) || error.message || 'Runner startup failed');
    process.exitCode = 1;
  }
}

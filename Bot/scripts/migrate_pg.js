#!/usr/bin/env node
'use strict';

const {
  listMigrationStatus,
  runMigrations,
  verifyPgSchemaCompatibility,
  createPool
} = require('../src/pgMigrations');

function parseArgs(argv = process.argv.slice(2)) {
  const opts = {
    apply: false,
    dryRun: false,
    status: false,
    verify: false,
    role: 'engine',
    allowProductionMigration: false,
    database: undefined,
    schema: undefined,
    targetVersion: undefined,
    json: true
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--apply') opts.apply = true;
    else if (arg === '--dry-run') opts.dryRun = true;
    else if (arg === '--status') opts.status = true;
    else if (arg === '--verify') opts.verify = true;
    else if (arg === '--allow-production-migration') opts.allowProductionMigration = true;
    else if (arg === '--json') opts.json = true;
    else if (arg === '--database' && argv[i + 1]) opts.database = argv[++i];
    else if (arg.startsWith('--database=')) opts.database = arg.slice('--database='.length);
    else if (arg === '--schema' && argv[i + 1]) opts.schema = argv[++i];
    else if (arg.startsWith('--schema=')) opts.schema = arg.slice('--schema='.length);
    else if (arg === '--role' && argv[i + 1]) opts.role = argv[++i];
    else if (arg.startsWith('--role=')) opts.role = arg.slice('--role='.length);
    else if (arg === '--target-version' && argv[i + 1]) opts.targetVersion = Number(argv[++i]);
    else if (arg.startsWith('--target-version=')) opts.targetVersion = Number(arg.slice('--target-version='.length));
    else if (arg === '--help' || arg === '-h') opts.help = true;
    else throw new Error(`UNKNOWN_ARGUMENT: ${arg}`);
  }
  return opts;
}

async function runCli(argv = process.argv.slice(2)) {
  const opts = parseArgs(argv);
  if (opts.help) {
    return {
      usage: 'node scripts/migrate_pg.js [--status|--dry-run|--apply|--verify] [--database <db>] [--schema <schema>] [--role <role>] [--target-version <n>] [--allow-production-migration]'
    };
  }
  const pool = createPool({
    ...(opts.database ? { database: opts.database } : {}),
    ...(opts.schema ? { schema: opts.schema } : {}),
    allowProductionMigration: opts.allowProductionMigration,
    max: 2
  });
  try {
    if (opts.verify) {
      return await verifyPgSchemaCompatibility(pool, { schema: opts.schema, role: opts.role });
    }
    if (opts.apply && !opts.dryRun) {
      return await runMigrations(pool, {
        schema: opts.schema,
        allowProductionMigration: opts.allowProductionMigration,
        dryRun: false,
        targetVersion: opts.targetVersion
      });
    }
    if (opts.dryRun) {
      return await runMigrations(pool, {
        schema: opts.schema,
        allowProductionMigration: opts.allowProductionMigration,
        dryRun: true,
        targetVersion: opts.targetVersion
      });
    }
    return await listMigrationStatus(pool, { schema: opts.schema });
  } finally {
    await pool.end().catch(() => {});
  }
}

if (require.main === module) {
  runCli()
    .then(result => {
      process.stdout.write(JSON.stringify(result, null, 2) + '\n');
    })
    .catch(err => {
      process.stderr.write(JSON.stringify({
        error: err.code || 'MIGRATION_ERROR',
        message: err.message
      }) + '\n');
      process.exitCode = 1;
    });
}

module.exports = { parseArgs, runCli };

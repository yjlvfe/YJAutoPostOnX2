'use strict';
const { parentPort, workerData } = require('node:worker_threads');
const { getDashboardSnapshot } = require('./normalizedStorage');

if (!workerData?.file) throw new TypeError('NORMALIZED_DASHBOARD_FILE_REQUIRED');
parentPort.on('message', message => {
  if (message?.type === 'close') {
    parentPort.close();
    return;
  }
  if (message?.type !== 'read') return;
  try {
    const snapshot = getDashboardSnapshot(workerData.file, { day: message.day || null });
    parentPort.postMessage({ id: message.id, snapshot });
  } catch (error) {
    parentPort.postMessage({ id: message.id, error: { name: error.name, message: error.message, code: error.code } });
  }
});

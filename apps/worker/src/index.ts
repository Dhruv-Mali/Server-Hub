import './env.js';
import { startMetricsWorker } from './poll/worker.js';

const runtime = await startMetricsWorker();

const close = async () => {
  await runtime.close();
};
process.once('SIGTERM', () => void close().then(() => process.exit(0)));
process.once('SIGINT', () => void close().then(() => process.exit(0)));

console.log('[worker] metrics polling started');

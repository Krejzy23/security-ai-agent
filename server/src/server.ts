import pino from 'pino';
import { loadConfig } from './config/index.js';
import { openDatabase } from './db/client.js';
import { createApp } from './app.js';
import { ScanService } from './modules/scans/service.js';
import { CveMonitorService } from './modules/cve-monitor/service.js';
import { AiService } from './modules/ai/service.js';

const config = loadConfig();
const logger = pino({ level: config.logLevel });
const database = openDatabase(config.databasePath);
const service = new ScanService(database, config);
const ai = new AiService(database, config);
service.recover();
ai.recover();
const monitor = new CveMonitorService(database, config, service);
monitor.recover();
const server = createApp(config, database, logger, service, ai, monitor).listen(config.port, config.host, () => {
  logger.info({ port: config.port }, 'Local API listening');
  monitor.start(() => logger.error('CVE monitoring tick failed'));
});
server.on('error', () => {
  logger.error('Server failed to start');
  database.close();
  process.exitCode = 1;
});
async function shutdown() {
  await monitor.stop();
  await Promise.all([service.shutdown(), ai.shutdown()]);
  monitor.reconcile();
  server.close(() => database.close());
}
process.once('SIGINT', shutdown);
process.once('SIGTERM', shutdown);

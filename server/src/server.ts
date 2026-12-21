import pino from 'pino';
import { loadConfig } from './config/index.js';
import { openDatabase } from './db/client.js';
import { createApp } from './app.js';
import { ScanService } from './modules/scans/service.js';

const config = loadConfig();
const logger = pino({ level: config.logLevel });
const database = openDatabase(config.databasePath);
const service = new ScanService(database, config);
service.recover();
const server = createApp(config, database, logger, service).listen(config.port, config.host, () => {
  logger.info({ port: config.port }, 'Local API listening');
});
server.on('error', () => {
  logger.error('Server failed to start');
  database.close();
  process.exitCode = 1;
});
async function shutdown() {
  await service.shutdown();
  server.close(() => database.close());
}
process.once('SIGINT', shutdown);
process.once('SIGTERM', shutdown);

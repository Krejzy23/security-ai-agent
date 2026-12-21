import pino from 'pino';
import { loadConfig } from './config/index.js';
import { openDatabase } from './db/client.js';
import { createApp } from './app.js';

const config = loadConfig();
const logger = pino({ level: config.logLevel });
const database = openDatabase(config.databasePath);
const server = createApp(config, database, logger).listen(config.port, config.host, () => {
  logger.info({ port: config.port }, 'Local API listening');
});
server.on('error', () => {
  logger.error('Server failed to start');
  database.close();
  process.exitCode = 1;
});
function shutdown() {
  server.close(() => database.close());
}
process.once('SIGINT', shutdown);
process.once('SIGTERM', shutdown);

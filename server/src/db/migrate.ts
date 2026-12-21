import { loadConfig } from '../config/index.js';
import { openDatabase } from './client.js';
import { applyMigrations } from './migration.js';

const database = openDatabase(loadConfig().databasePath);
try {
  applyMigrations(database);
  console.log('Database migrations applied.');
} finally {
  database.close();
}

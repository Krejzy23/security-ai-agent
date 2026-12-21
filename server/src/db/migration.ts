import { migrate } from 'drizzle-orm/better-sqlite3/migrator';
import { fileURLToPath } from 'node:url';
import type { AppDatabase } from './client.js';

export function applyMigrations(database: AppDatabase) {
  migrate(database.db, {
    migrationsFolder: fileURLToPath(new URL('../../src/db/migrations', import.meta.url)),
  });
}

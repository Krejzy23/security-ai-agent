import { migrate } from 'drizzle-orm/better-sqlite3/migrator';
import { fileURLToPath } from 'node:url';
import type { AppDatabase } from './client.js';

export function applyMigrations(database: AppDatabase) {
  // SQLite table rebuilds require foreign keys to be disabled outside the transaction.
  // The rebuild migration checks relationships inside Drizzle's transaction before committing.
  const existingViolations = database.sqlite.pragma('foreign_key_check') as unknown[];
  if (existingViolations.length > 0) throw new Error('Existing database has invalid foreign keys');
  database.sqlite.pragma('foreign_keys = OFF');
  try {
    migrate(database.db, {
      migrationsFolder: fileURLToPath(new URL('../../src/db/migrations', import.meta.url)),
    });
    const violations = database.sqlite.pragma('foreign_key_check') as unknown[];
    if (violations.length > 0) throw new Error('Migration failed foreign key validation');
  } finally {
    database.sqlite.pragma('foreign_keys = ON');
  }
}

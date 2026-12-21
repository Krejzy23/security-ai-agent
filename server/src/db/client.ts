import Database from 'better-sqlite3';
import { drizzle } from 'drizzle-orm/better-sqlite3';
import { mkdirSync, chmodSync, lstatSync, existsSync } from 'node:fs';
import { dirname } from 'node:path';
import * as schema from './schema/index.js';

export function openDatabase(path: string) {
  if (path !== ':memory:') {
    const directory = dirname(path);
    mkdirSync(directory, { recursive: true, mode: 0o700 });
    if (!lstatSync(directory).isDirectory()) throw new Error('Invalid database directory');
    chmodSync(directory, 0o700);
    if (existsSync(path) && !lstatSync(path).isFile()) throw new Error('Invalid database file');
  }
  const sqlite = new Database(path);
  try {
    if (path !== ':memory:') chmodSync(path, 0o600);
    sqlite.pragma('foreign_keys = ON');
    sqlite.pragma('journal_mode = WAL');
    sqlite.pragma('busy_timeout = 5000');
    const db = drizzle(sqlite, { schema });
    return { sqlite, db, close: () => sqlite.close() };
  } catch (error) {
    sqlite.close();
    throw error;
  }
}

export type AppDatabase = ReturnType<typeof openDatabase>;

import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import type { Env } from '../src/types.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MIGRATION_0001 = fs.readFileSync(
  path.resolve(__dirname, '../migrations/0001_init.sql'),
  'utf8',
);
const MIGRATION_0002 = fs.readFileSync(
  path.resolve(__dirname, '../migrations/0002_traffic_events.sql'),
  'utf8',
);

/**
 * Faithful in-memory D1Database adapter backed by Node 26's real SQLite engine
 * (`node:sqlite` DatabaseSync), applying all D1 migrations sequentially to an empty DB.
 */
export function createTestD1Database(): D1Database {
  const db = new DatabaseSync(':memory:');
  db.exec(MIGRATION_0001);
  db.exec(MIGRATION_0002);

  class FakePreparedStatement {
    private readonly sql: string;
    private params: unknown[] = [];

    constructor(sql: string) {
      this.sql = sql;
    }

    bind(...values: unknown[]) {
      const clone = new FakePreparedStatement(this.sql);
      clone.params = values;
      return clone;
    }

    async first<T = Record<string, unknown>>(colName?: string): Promise<T | null> {
      const stmt = db.prepare(this.sql);
      const row = stmt.get(...(this.params as Array<string | number | null | Uint8Array>)) as
        | Record<string, unknown>
        | undefined;
      if (!row) return null;
      if (colName) return (row[colName] as T) ?? null;
      return row as T;
    }

    async all<T = Record<string, unknown>>() {
      const stmt = db.prepare(this.sql);
      const results = stmt.all(
        ...(this.params as Array<string | number | null | Uint8Array>),
      ) as T[];
      return {
        results,
        success: true,
        meta: {},
      };
    }

    async run() {
      const stmt = db.prepare(this.sql);
      const info = stmt.run(...(this.params as Array<string | number | null | Uint8Array>));
      return {
        results: [],
        success: true,
        meta: { changes: Number(info.changes) },
      };
    }
  }

  return {
    prepare(query: string) {
      return new FakePreparedStatement(query);
    },
    async batch(statements: FakePreparedStatement[]) {
      const out = [];
      for (const s of statements) {
        out.push(await s.run());
      }
      return out;
    },
    async exec(query: string) {
      db.exec(query);
      return { count: 1, duration: 0 };
    },
  } as unknown as D1Database;
}

export async function generateEd25519KeypairB64(): Promise<{
  privateKeyPkcs8B64: string;
  publicKeyRawB64: string;
  publicKeySpkiB64: string;
}> {
  const kp = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, [
    'sign',
    'verify',
  ])) as CryptoKeyPair;
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', kp.privateKey));
  const rawPub = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', kp.publicKey));
  return {
    privateKeyPkcs8B64: Buffer.from(pkcs8).toString('base64'),
    publicKeyRawB64: Buffer.from(rawPub).toString('base64'),
    publicKeySpkiB64: Buffer.from(spki).toString('base64'),
  };
}

export async function createTestEnv(overrides?: Partial<Env>) {
  const ed = await generateEd25519KeypairB64();
  const db = createTestD1Database();
  const env: Env = {
    DB: db,
    PROXY_HOST: 'kaze.example.invalid',
    PROXY_PORT: '8443',
    PROXY_HTTP_PORT: '3128',
    CONTROL_PLANE_URL: 'https://kaze-api.example.invalid',
    ED25519_PRIVATE_KEY_B64: ed.privateKeyPkcs8B64,
    MASTER_PEPPER: 'synthetic-test-master-pepper-32-bytes-minimum!',
    NODE_SYNC_SECRET: 'synthetic-node-sync-secret-32-bytes-minimum!',
    ADMIN_SECRET: 'synthetic-admin-secret-32-bytes-minimum-val!',
    ...overrides,
  };
  return { env, ed };
}

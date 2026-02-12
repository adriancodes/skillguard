/**
 * Drizzle ORM client singleton for Turso.
 *
 * Uses libsql's HTTP client to connect to Turso's edge SQLite.
 * The client is created once and reused across all requests
 * (Next.js module caching handles this in both dev and prod).
 */

import { drizzle } from "drizzle-orm/libsql";
import { createClient } from "@libsql/client";
import * as schema from "./schema";

function createDb() {
  const url = process.env.TURSO_DATABASE_URL;
  if (!url) {
    throw new Error(
      "TURSO_DATABASE_URL is not set. Add it to .env.local or your environment.",
    );
  }

  const client = createClient({
    url,
    authToken: process.env.TURSO_AUTH_TOKEN,
  });

  return drizzle(client, { schema });
}

// Lazy singleton — deferred until first query so `next build` doesn't require
// TURSO_DATABASE_URL to be present during the static-analysis / page-data phase.
const globalForDb = globalThis as unknown as { __db: ReturnType<typeof createDb> | undefined };

function getInstance(): ReturnType<typeof createDb> {
  if (!globalForDb.__db) {
    globalForDb.__db = createDb();
  }
  return globalForDb.__db;
}

export const db = new Proxy({} as ReturnType<typeof createDb>, {
  get(_, prop: string | symbol) {
    return getInstance()[prop as keyof ReturnType<typeof createDb>];
  },
});

// Pass a pg Pool for a database with the table created by postgres.py.
import { LedgerStore } from "scoped-execution-protocol/state";
import type { Pool } from "pg";

export class PostgresStore extends LedgerStore {
  constructor(private pool: Pool, private tenant: string) { super(); }
  protected async transaction<T>(change: (entries: Map<string, unknown>) => T, write: boolean) {
    const db = await this.pool.connect();
    try {
      await db.query("BEGIN");
      await db.query("INSERT INTO sxp_state VALUES ($1, '{}') ON CONFLICT DO NOTHING", [this.tenant]);
      const { rows } = await db.query("SELECT data FROM sxp_state WHERE tenant=$1 FOR UPDATE", [this.tenant]);
      const entries = new Map(Object.entries(rows[0].data));
      const result = change(entries);
      if (write) await db.query("UPDATE sxp_state SET data=$1 WHERE tenant=$2", [JSON.stringify(Object.fromEntries(entries)), this.tenant]);
      await db.query("COMMIT");
      return result;
    } catch (error) {
      await db.query("ROLLBACK");
      throw error;
    } finally { db.release(); }
  }
}

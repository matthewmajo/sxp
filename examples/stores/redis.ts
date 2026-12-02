// Pass a node-redis client factory. Each optimistic transaction owns its connection.
import { LedgerStore } from "scoped-execution-protocol/state";
import { WatchError, type RedisClientType } from "redis";

export class RedisStore extends LedgerStore {
  constructor(private connect: () => Promise<RedisClientType>, private key: string) { super(); }
  protected async transaction<T>(change: (entries: Map<string, unknown>) => T, write: boolean) {
    const db = await this.connect();
    try {
      for (let attempt = 0; attempt < 32; attempt++) {
        await db.watch(this.key);
        const entries = new Map<string, unknown>(JSON.parse(await db.get(this.key) ?? "[]"));
        const result = change(entries);
        if (!write) return result;
        try {
          if (await db.multi().set(this.key, JSON.stringify([...entries])).exec()) return result;
        } catch (err) {
          if (!(err instanceof WatchError)) throw err;
        }
      }
      throw new Error("Redis transaction retries exhausted");
    } finally { await db.quit(); }
  }
}

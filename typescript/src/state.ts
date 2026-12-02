import { withStateLock } from "./state-lock.js";
import { canonicalJson, sha256Hex } from "./canonical.js";
import { SXPError } from "./types.js";

/** Sized so the default 300 s replay window holds about 218 envelopes a second before it fails closed. */
export const DEFAULT_MAX_NONCES = 65_536;

/** The window is full of IDs that are still inside their TTL. Forgetting one would let it be replayed, so refuse instead. */
export function replayCapacityExceeded(): SXPError {
  return new SXPError(
    "REPLAY_CAPACITY_EXCEEDED",
    "The replay window is full of unexpired envelope IDs.",
    "Retry later with a new envelope, or raise the capacity or use a shared StateStore.",
  );
}

/**
 * What replay protection needs from shared state: atomically remember a nonce for `ttlMs`.
 *
 * A store may throw `REPLAY_CAPACITY_EXCEEDED` when it cannot remember another live ID. It must never forget a live
 * ID to make room: failing closed is the contract.
 */
export interface StateStore extends Partial<Pick<LedgerStore, "reserveGrantSpend" | "reserveIfUnder" | "consumePreviewLease" | "set" | "get" | "replaceIfEqual" | "incrAtomic" | "scanPrefix">> {
  /** Resolves to `true` when `nonce` is new (and is now remembered until `nowMs + ttlMs`), `false` when it is already remembered. */
  checkAndMarkNonce(nonce: string, opts: { ttlMs: number; nowMs: number }): boolean | Promise<boolean>;
}

type Entries = Map<string, unknown>;
export abstract class LedgerStore {
  protected abstract transaction<T>(change: (entries: Entries) => T, write: boolean): Promise<T>;
  checkAndMarkNonce(nonce: string, opts: { ttlMs: number; nowMs: number }): boolean | Promise<boolean> {
    return this.transaction(entries => {
      const key = "nonce:" + nonce;
      let live = 0;
      for (const [name, expiry] of entries) {
        if (!name.startsWith("nonce:")) continue;
        if (typeof expiry !== "number") throw Error("Invalid nonce expiry");
        if (expiry <= opts.nowMs) entries.delete(name);
        else live++;
      }
      if (entries.has(key)) return false;
      if (live >= DEFAULT_MAX_NONCES) throw replayCapacityExceeded();
      entries.set(key, opts.nowMs + opts.ttlMs);
      return true;
    }, true);
  }
  updateDocument<T>(key: string, update: (prior: unknown) => [unknown, T]): Promise<T> {
    return this.transaction(entries => {
      const [value, result] = update(structuredClone(entries.get(key)));
      entries.set(key, value);
      return result;
    }, true);
  }
  get(key: string) { return this.transaction(entries => entries.get(key), false); }
  set(key: string, value: unknown) {
    return this.transaction(entries => { entries.set(key, structuredClone(value)); }, true);
  }
  scanPrefix(prefix: string) {
    return this.transaction(entries => [...entries].filter(([key]) => key.startsWith(prefix))
      .sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0), false);
  }
  replaceIfEqual(key: string, expected: unknown, value: unknown) {
    return this.transaction(entries => {
      if (!entries.has(key) || canonicalJson(entries.get(key)) !== canonicalJson(expected)) return false;
      if (value === null) entries.delete(key);
      else entries.set(key, structuredClone(value));
      return true;
    }, true);
  }
  reserveIfUnder(key: string, delta: number, limit: number): Promise<[boolean, number]> {
    if (!Number.isFinite(delta) || delta < 0 || !Number.isFinite(limit)) throw new RangeError("Invalid reservation");
    return this.transaction(entries => {
      const current = entries.get(key) ?? 0;
      if (typeof current !== "number" || !Number.isFinite(current)) throw new Error("Corrupt ledger");
      const projected = current + delta;
      if (projected > limit) return [false, projected];
      entries.set(key, projected);
      return [true, projected];
    }, true);
  }
  incrAtomic(key: string, delta: number) {
    return this.transaction(entries => {
      const current = entries.get(key) ?? 0;
      if (typeof current !== "number" || !Number.isFinite(current + delta)) throw new Error("Invalid ledger increment");
      const total = Math.max(0, current + delta);
      entries.set(key, total);
      return total;
    }, true);
  }
  async issuePreview(id: string, binding: string, exp: number) {
    await this.transaction(entries => {
      let live = 0;
      for (const [key, value] of entries) {
        if (!key.startsWith("mrtr:")) continue;
        const record = value as {exp: number};
        if (record.exp <= Date.now() / 1000) entries.delete(key);
        else live++;
      }
      if (live >= 4096 || entries.has("mrtr:" + id)) throw new SXPError("LEASE_CAPACITY", "Too many outstanding previews");
      entries.set("mrtr:" + id, {binding, exp});
    }, true);
  }
  reserveBatch(requests: Array<{key:string; delta:number; limit:number}>) {
    return this.transaction(entries => {
      const totals = new Map<string, number>();
      for (const {key,delta,limit} of requests) {
        const current = totals.get(key) ?? entries.get(key) ?? 0;
        if (typeof current !== "number" || !Number.isFinite(current) || !Number.isFinite(delta) || delta < 0 || !Number.isFinite(limit))
          throw Error("Invalid reservation");
        if (current + delta > limit) return {key,projected:current+delta,limit};
        totals.set(key,current + delta);
      }
      for (const [key,value] of totals) entries.set(key,value);
      return null;
    }, true);
  }
  releaseBatch(holds: Array<{key:string; amount:number}>, receipt?: {key:string; expected:unknown}) {
    return this.transaction(entries => {
      if (receipt && (!entries.has(receipt.key) || canonicalJson(entries.get(receipt.key)) !== canonicalJson(receipt.expected))) return false;
      const totals = new Map<string,number>();
      for (const {key,amount} of holds) {
        const current = totals.get(key) ?? entries.get(key) ?? 0;
        if (typeof current !== "number" || !Number.isFinite(amount) || amount < 0 || current < amount) throw Error("Invalid spend release");
        totals.set(key,current-amount);
      }
      for (const [key,total] of totals) entries.set(key,total);
      if (receipt) entries.delete(receipt.key);
      return true;
    }, true);
  }
  reserveGrantSpend(grantId: string, delta: number, ceiling: number) {
    return this.reserveIfUnder("grant-spend:" + grantId, delta, ceiling);
  }
  consumePreviewLease(id: string, expected: unknown) {
    return this.replaceIfEqual("lease:" + id, expected, null);
  }
}

/**
 * In-process store, so several `ReplayGuard`s (or one guard and a test) can share a window. Bounded: expired IDs go
 * first, and a store that is still full of live IDs throws `REPLAY_CAPACITY_EXCEEDED` rather than forget one.
 */
export class MemoryStateStore extends LedgerStore implements StateStore {
  private entries = new Map<string, unknown>();
  protected async transaction<T>(change: (entries: Entries) => T): Promise<T> {
    return structuredClone(change(this.entries));
  }
  private readonly seen = new Map<string, number>();
  private earliest = Infinity; // a lower bound on every expiry, so a full store is not rescanned while nothing can have expired

  constructor(private readonly maxEntries = DEFAULT_MAX_NONCES) {
    super();
    if (!Number.isSafeInteger(maxEntries) || maxEntries < 1) throw new RangeError("maxEntries must be a positive integer.");
  }

  checkAndMarkNonce(nonce: string, { ttlMs, nowMs }: { ttlMs: number; nowMs: number }): boolean {
    const expiry = this.seen.get(nonce);
    if (expiry !== undefined && expiry > nowMs) return false;
    this.seen.delete(nonce); // an expired record is replaced by a young one
    if (this.seen.size >= this.maxEntries) {
      if (nowMs >= this.earliest) {
        let next = Infinity;
        for (const [id, until] of this.seen) {
          if (until <= nowMs) this.seen.delete(id);
          else next = Math.min(next, until);
        }
        this.earliest = next;
      }
      if (this.seen.size >= this.maxEntries) throw replayCapacityExceeded();
    }
    this.seen.set(nonce, nowMs + ttlMs);
    this.earliest = Math.min(this.earliest, nowMs + ttlMs);
    return true;
  }
}

function errorCode(error: unknown): string | undefined {
  return typeof error === "object" && error !== null ? (error as { code?: string }).code : undefined;
}

/**
 * Durable replay memory in a directory, one small file per nonce: it survives restarts and is shared by every
 * process on the same host that points at the same directory. For several hosts, implement `StateStore` over a
 * shared service instead.
 *
 * A bounded, local-process lock coordinates atomic state-file replacements and nonce expiry.
 */
export class FileStateStore extends LedgerStore implements StateStore {
  protected transaction<T>(change: (entries: Entries) => T, write: boolean): Promise<T> {
    return withStateLock(this.directory, async () => {
      const fs = await import("node:fs/promises");
      const path = this.directory + "/ledger.json";
      let entries: Entries;
      try {
        entries = new Map(JSON.parse(await fs.readFile(path, "utf8")));
      } catch (err) {
        if (errorCode(err) !== "ENOENT") throw err;
        entries = new Map();
      }
      const result = change(entries);
      if (write) {
        const temp = path + "." + crypto.randomUUID() + ".tmp";
        try {
          await fs.writeFile(temp, canonicalJson([...entries]), { flag: "wx" });
          await fs.rename(temp, path);
        } finally {
          await fs.unlink(temp).catch(() => undefined);
        }
      }
      return result;
    });
  }
  private marks = 0;

  constructor(readonly directory: string, private readonly opts: { sweepEvery?: number; maxEntries?: number } = {}) {
    super();
    if (!directory) throw new RangeError("A state directory is required.");
    if (opts.maxEntries !== undefined && (!Number.isSafeInteger(opts.maxEntries) || opts.maxEntries < 1))
      throw new RangeError("maxEntries must be a positive integer");
  }

  async checkAndMarkNonce(nonce: string, { ttlMs, nowMs }: { ttlMs: number; nowMs: number }): Promise<boolean> {
    return withStateLock(this.directory, async () => {
      const fs = await import("node:fs/promises");
      // Preserve existing v2 nonce filenames across rolling upgrades.
      const path = this.directory + "/" + await sha256Hex(nonce) + ".nonce";
      if (this.marks++ % (this.opts.sweepEvery ?? 256) === 0) await this.sweepLocked(nowMs);
      try {
        const raw = await fs.readFile(path, "utf8");
        if (!raw.trim() || !(Number(raw) <= nowMs)) return false;
        await fs.unlink(path);
      } catch (err) {
        if (errorCode(err) !== "ENOENT") throw err;
      }
      const count = (await fs.readdir(this.directory)).filter(name => name.endsWith(".nonce")).length;
      const capacity = this.opts.maxEntries ?? DEFAULT_MAX_NONCES;
      if (count >= capacity) {
        await this.sweepLocked(nowMs);
        if ((await fs.readdir(this.directory)).filter(name => name.endsWith(".nonce")).length >= capacity)
          throw replayCapacityExceeded();
      }
      await fs.writeFile(path, String(nowMs + ttlMs), { flag: "wx" });
      return true;
    });
  }

  /** Delete expired records and abandoned staging files; returns how many were removed. Runs periodically on its own. */
  async sweep(nowMs = Date.now()): Promise<number> {
    return withStateLock(this.directory, () => this.sweepLocked(nowMs));
  }
  private async sweepLocked(nowMs: number): Promise<number> {
    const fs = await import("node:fs/promises");
    let removed = 0;
    for (const name of await fs.readdir(this.directory).catch(() => [] as string[])) {
      const path = `${this.directory}/${name}`;
      if (name.endsWith(".nonce")) {
        const text = await fs.readFile(path, "utf8").catch(() => "");
        if (text.trim() !== "" && Number(text) <= nowMs) removed += await fs.unlink(path).then(() => 1, () => 0);
      } else if (name.endsWith(".tmp")) {
        const age = await fs.stat(path).then((s) => nowMs - s.mtimeMs, () => 0);
        if (age > 60_000) removed += await fs.unlink(path).then(() => 1, () => 0);
      }
    }
    return removed;
  }
}

/** Run against a dedicated test store. Pass a new connection factory to check durability. */
export async function verifyStateStoreContract(store: LedgerStore & StateStore, opts: {
  reopen?: () => LedgerStore & StateStore; replayCapacity?: number;
} = {}): Promise<void> {
  const id = crypto.randomUUID(), lease = "lease:" + id, held = "uncertain:" + id;
  const nonceOpts = { ttlMs: 300_000, nowMs: Date.now() };
  await store.set(lease, "pending");
  await store.set(held, { held: 2 });
  if (!await store.consumePreviewLease(id, "pending") || await store.consumePreviewLease(id, "pending")) throw Error("Lease replay");
  if (!(await store.reserveGrantSpend(id, 2, 3))[0] || (await store.reserveGrantSpend(id, 2, 3))[0]) throw Error("Grant ceiling");
  if (!await store.checkAndMarkNonce(id, nonceOpts) || await store.checkAndMarkNonce(id, nonceOpts)) throw Error("Nonce replay");
  if (opts.replayCapacity !== undefined) {
    for (let i = 1; i < opts.replayCapacity; i++) await store.checkAndMarkNonce(id + i, nonceOpts);
    try {
      await store.checkAndMarkNonce(id + "-overflow", nonceOpts);
      throw Error("Replay capacity failed open");
    } catch (err) {
      if (errorCode(err) !== "REPLAY_CAPACITY_EXCEEDED") throw err;
    }
  }
  const view = opts.reopen?.() ?? store;
  if (canonicalJson(await view.get(held)) !== '{"held":2}' || await view.get("grant-spend:" + id) !== 2 ||
      await view.get(lease) !== undefined || await view.checkAndMarkNonce(id, nonceOpts)) throw Error("Committed ledger state lost");
}

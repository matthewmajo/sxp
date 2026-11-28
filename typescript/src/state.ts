import { sha256Hex } from "./canonical.js";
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
 * This is the replay slice of Python's `StateStore`. Python's also holds spend counters; in TypeScript those
 * stay in the kernel (`railTotals`), so a durable spend ledger is Python-only.
 *
 * A store may throw `REPLAY_CAPACITY_EXCEEDED` when it cannot remember another live ID. It must never forget a live
 * ID to make room: failing closed is the contract.
 */
export interface StateStore {
  /** Resolves to `true` when `nonce` is new (and is now remembered until `nowMs + ttlMs`), `false` when it is already remembered. */
  checkAndMarkNonce(nonce: string, opts: { ttlMs: number; nowMs: number }): boolean | Promise<boolean>;
}

/**
 * In-process store, so several `ReplayGuard`s (or one guard and a test) can share a window. Bounded: expired IDs go
 * first, and a store that is still full of live IDs throws `REPLAY_CAPACITY_EXCEEDED` rather than forget one.
 */
export class MemoryStateStore implements StateStore {
  private readonly seen = new Map<string, number>();
  private earliest = Infinity; // a lower bound on every expiry, so a full store is not rescanned while nothing can have expired

  constructor(private readonly maxEntries = DEFAULT_MAX_NONCES) {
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
 * A nonce is claimed with an atomic hard link from a fully written staging file, so another worker can never
 * observe a half-written record. The one remaining gap is inherent to expiry: two workers that first see the
 * same already-expired ID at the same instant can both claim it. A freshness window (which `ReplayGuard` must
 * cover twice over) rejects such an old envelope before it ever reaches the store.
 */
export class FileStateStore implements StateStore {
  private marks = 0;

  constructor(readonly directory: string, private readonly opts: { sweepEvery?: number } = {}) {
    if (!directory) throw new RangeError("A state directory is required.");
  }

  async checkAndMarkNonce(nonce: string, { ttlMs, nowMs }: { ttlMs: number; nowMs: number }): Promise<boolean> {
    const fs = await import("node:fs/promises");
    await fs.mkdir(this.directory, { recursive: true, mode: 0o700 });
    if (this.marks++ % (this.opts.sweepEvery ?? 256) === 0) await this.sweep(nowMs);
    const key = await sha256Hex(nonce); // never let a caller-chosen string become a path
    const path = `${this.directory}/${key}.nonce`;
    const staging = `${this.directory}/${key}.${crypto.randomUUID()}.tmp`;
    await fs.writeFile(staging, String(nowMs + ttlMs), { flag: "wx" });
    try {
      for (let attempt = 0; attempt < 3; attempt += 1) {
        try {
          await fs.link(staging, path);
          return true;
        } catch (error) {
          if (errorCode(error) !== "EEXIST") throw error;
        }
        let text: string;
        try {
          text = await fs.readFile(path, "utf8");
        } catch {
          continue; // swept between the two calls: claim it on the next pass
        }
        const expiry = text.trim() === "" ? Number.NaN : Number(text);
        if (!(expiry <= nowMs)) return false; // still remembered, or unreadable: fail closed
        await fs.unlink(path).catch(() => undefined); // expired: forget it, then claim it
      }
      return false;
    } finally {
      await fs.unlink(staging).catch(() => undefined);
    }
  }

  /** Delete expired records and abandoned staging files; returns how many were removed. Runs periodically on its own. */
  async sweep(nowMs = Date.now()): Promise<number> {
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

import { SXPError } from "./types.js";
import type { DataPolicy, EffectClass } from "./types.js";

/**
 * Pending `REF#` handles: bounded background execution for long-running read tools.
 *
 * A tool only produces an outcome. Everything that touches the kernel (DAG, audit log, taint, branch
 * policy, store, spend) happens when the owner pulls that outcome, so no event bus is needed.
 */
export type PendingStatus = "running" | "completed" | "failed" | "cancelled";

export const MAX_PENDING_RUNNING = 64;
export const MAX_PENDING_RECORDS = 1024;
const ERROR_CODE = /^[A-Z][A-Z0-9_]{0,63}$/;

/** Handed to a long-running tool as its third argument. */
export interface ToolContext {
  /** Report completion as a finite number in [0, 1]. Free text is rejected: it would be an unscreened string in a model-visible view. */
  progress(value: number): void;
  /** Aborted when the call is cancelled. A late result is dropped whether or not the tool honours it. */
  signal: AbortSignal;
}

/** Thrown from `progress()` once the handle has been cancelled. */
export class PendingCancelled extends Error {
  constructor() { super("This call was cancelled."); this.name = "PendingCancelled"; }
}

/** A tool controls its own error text, so only a well-formed code ever reaches a model-visible view. */
export function failureCode(error: unknown, isElicitation: boolean): string {
  if (isElicitation) return "ELICITATION_UNSUPPORTED";
  return error instanceof SXPError && typeof error.code === "string" && ERROR_CODE.test(error.code) ? error.code : "TOOL_ERROR";
}

export class PendingCall {
  status: PendingStatus = "running";
  progress: number | null = null;
  errorCode: string | null = null;
  outcome: { ok: true; value: unknown } | { ok: false; error: unknown } | null = null;
  /** Set while the outcome is being applied, so concurrent pulls share one settlement and cancel is refused. */
  settlement: Promise<void> | null = null;
  readonly abort = new AbortController();
  readonly createdAtMs = Date.now();
  /** Apply a result to the kernel exactly as a synchronous call would. Released when the call ends. */
  commit: ((value: unknown) => Promise<unknown>) | null = null;
  refund: (() => void) | null = null;
  /** Keep the reservation and issue a receipt, for a failure that does not prove nothing was committed. Resolves to null when nothing is at stake. */
  hold: ((code: string) => Promise<string | null>) | null = null;

  constructor(
    readonly shortId: string,
    readonly target: string,
    readonly effect: EffectClass,
    readonly subject: string,
    readonly branch: string,
    readonly policy: DataPolicy,
  ) {}

  reportProgress(value: unknown): void {
    if (this.abort.signal.aborted) throw new PendingCancelled();
    if (typeof value !== "number" || !Number.isFinite(value)) throw new TypeError("progress must be a finite number between 0 and 1.");
    this.progress = Math.round(Math.min(1, Math.max(0, value)) * 10_000) / 10_000;
  }

  finish(outcome: NonNullable<PendingCall["outcome"]>): void {
    // A cancelled or settled call has already released its result, so a late one is dropped here.
    if (this.status === "running" && this.outcome === null) this.outcome = outcome;
  }

  end(status: Exclude<PendingStatus, "running">, errorCode: string | null = null): void {
    this.status = status;
    this.errorCode = errorCode;
    this.outcome = null;
    this.commit = null;
    this.refund = null;
    this.hold = null;
  }

  /** Model-visible status. It carries no tool output: only the target name, a number and a code. */
  view(): Record<string, unknown> {
    const out: Record<string, unknown> = { ref: this.shortId, view: "status", status: this.status, label: this.target };
    if (this.status === "running" && this.progress !== null) out.progress = this.progress;
    if (this.status === "failed") out.error_code = this.errorCode;
    return out;
  }
}

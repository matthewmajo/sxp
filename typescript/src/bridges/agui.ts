export function buildAgUiEvent(type: string, runId: string, extra: Record<string, unknown> = {}): Record<string, unknown> {
  return { type, runId, timestamp: Date.now(), ...extra };
}

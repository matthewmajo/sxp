import type { AgentKernel } from "../kernel.js";

export function exportToolsOpenAI(kernel: AgentKernel, opts?: { query?: string; maxTools?: number; flat?: boolean }): Array<Record<string, unknown>> {
  return kernel.exportActiveTools(opts).map((t) => ({ type: "function", function: { name: t.name, description: t.description, parameters: t.parameters } }));
}
export function exportToolsAnthropic(kernel: AgentKernel, opts?: { query?: string; maxTools?: number; flat?: boolean }): Array<Record<string, unknown>> {
  return kernel.exportActiveTools(opts).map((t) => ({ name: t.name, description: t.description, input_schema: t.parameters }));
}
export function exportToolsGemini(kernel: AgentKernel, opts?: { query?: string; maxTools?: number; flat?: boolean }): Array<Record<string, unknown>> {
  return kernel.exportActiveTools(opts).map((t) => ({ name: t.name, description: t.description, parameters: t.parameters }));
}

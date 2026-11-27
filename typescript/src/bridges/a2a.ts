import type { AgentKernel } from "../kernel.js";
import type { Clearance } from "../types.js";

export function generateA2AAgentCard(kernel: AgentKernel, baseUrl = "https://agent.local", clearance?: Clearance): Record<string, unknown> {
  const c: Clearance = clearance ?? { max_classification: "public", allowed_residencies: ["*"], allowed_purposes: ["*"] };
  return {
    name: "sxp-agent",
    url: baseUrl.replace(/\/$/, ""),
    version: "0.5.1",
    protocolVersion: "1.0",
    capabilities: { streaming: true, pushNotifications: false, stateTransitionHistory: true },
    skills: kernel.listPublicTools(c).map((t) => ({ id: t.name, name: t.name, description: t.description, inputSchema: t.inputSchema })),
    extensions: { sxp_native: true, sxp_profiles: [...kernel.supportedProfiles] },
  };
}

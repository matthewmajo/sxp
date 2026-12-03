#!/usr/bin/env node
import * as process from "node:process";
import nodeProcess from "node:process";
import { join, resolve, dirname, relative, sep, isAbsolute } from "node:path";
import { FileStateStore } from "./state.js";
import { hookDecision, loadSkill, readPins } from "./harness.js";

async function main() {
  const [command, stage, ...args] = process.argv.slice(2);
  if (command === "pin" && stage === "--skill") {
    const [input, flag, location = "sxp.pins.json"] = args;
    if (!input || (flag !== undefined && flag !== "--pins") || args.length > 3)
      throw Error("Usage: sxp pin --skill DIR [--pins FILE]");
    const skill = await loadSkill(input),
      pins = await readPins(location);
    const inside = relative(skill.path, resolve(location));
    if (
      inside !== ".." &&
      !inside.startsWith(".." + sep) &&
      !isAbsolute(inside)
    )
      throw Error("Place pins outside the bundle");
    process.stderr.write(JSON.stringify(skill) + "\n");
    if (!process.stdin.isTTY)
      throw Error("Skill pinning requires interactive confirmation");
    const rl = (await import("node:readline/promises")).createInterface({
      input: process.stdin,
      output: process.stderr,
    });
    try {
      if ((await rl.question("Type yes to pin this bundle: ")).trim() !== "yes")
        return 1;
    } finally {
      rl.close();
    }
    const key =
      relative(dirname(resolve(location)), skill.path)
        .split(sep)
        .join("/") || ".";
    Object.defineProperty(pins.skills, key, {
      value: { hash_alg: skill.hash_alg, bundle_sha256: skill.bundle_sha256 },
      enumerable: true,
      configurable: true,
    });
    const fs = await import("node:fs/promises"),
      temp = location + "." + crypto.randomUUID() + ".tmp";
    try {
      await fs.writeFile(temp, JSON.stringify(pins, null, 2), { flag: "wx" });
      await fs.rename(temp, location);
    } finally {
      await fs.unlink(temp).catch(() => undefined);
    }
    return 0;
  }
  if (command !== "hook" || (stage !== "pre-tool" && stage !== "post-tool"))
    throw Error(
      "Usage: sxp hook pre-tool|post-tool [--format generic|claude-code] [--workspace DIR] [--pins FILE] [--state DIR]",
    );
  const options = new Map<string, string>();
  for (let i = 0; i < args.length; i += 2) {
    if (
      !["--workspace", "--pins", "--format", "--state"].includes(args[i]) ||
      !args[i + 1]
    )
      throw Error("Invalid hook option");
    options.set(args[i], args[i + 1]);
  }
  const root = resolve(options.get("--workspace") ?? "."),
    format = options.get("--format") ?? "generic";
  if (!["claude-code", "generic"].includes(format))
    throw Error("Unknown hook format");
  let decision: { decision: string; reason: string; ref?: string | null };
  try {
    const decoder = new TextDecoder("utf-8", { fatal: true });
    let raw = "",
      size = 0;
    for await (const chunk of process.stdin) {
      size += chunk.length;
      if (size > 1_048_576) throw Error("Hook frame too large");
      raw += decoder.decode(chunk, { stream: true });
    }
    const payload = JSON.parse(raw + decoder.decode());
    decision = await hookDecision(stage, payload, {
      workspace: root,
      pinsPath: options.get("--pins") ?? join(root, "sxp.pins.json"),
      store: new FileStateStore(
        options.get("--state") ?? join(root, ".sxp", "hooks"),
      ),
    });
  } catch (err) {
    decision = {
      decision: "deny",
      reason: err instanceof Error ? err.message : "Invalid hook request",
    };
  }
  const out =
    format === "generic"
      ? decision
      : {
          hookSpecificOutput:
            stage === "pre-tool"
              ? {
                  hookEventName: "PreToolUse",
                  permissionDecision: decision.decision,
                  permissionDecisionReason: decision.reason,
                }
              : {
                  hookEventName: "PostToolUse",
                  additionalContext: decision.ref ?? decision.reason,
                  ...(decision.ref
                    ? { updatedMCPToolOutput: { ref: decision.ref } }
                    : {}),
                },
        };
  process.stdout.write(JSON.stringify(out) + "\n");
  return format === "generic" && decision.decision === "deny" ? 2 : 0;
}
nodeProcess.exitCode = await main().catch((err) => {
  process.stderr.write(err.message + "\n");
  return 2;
});

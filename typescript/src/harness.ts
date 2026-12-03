import * as fs from "node:fs/promises";
import * as path from "node:path";
import { matches, micros, type Caveat } from "./grants.js";
import { canonicalJson, sha256Hex } from "./canonical.js";
import { EFFECT_RANK, SXPError, type EffectClass } from "./types.js";
import { classifyUpstreamTool } from "./bridges/mcp.js";
import { verifyContract, type Pins } from "./bridges/pins.js";
import type { LedgerStore } from "./state.js";

type Obj = Record<string, unknown>;
export interface WorkspacePolicy {
  protected_paths?: string[];
  allowed_paths?: string[];
  blocked_commands?: string[];
  allowed_tools?: string[];
  allowed_mcp_servers?: string[];
  redact_fields?: string[];
  max_spend_usd?: number;
  max_effect?: EffectClass;
}
const listFields = [
  "protected_paths",
  "allowed_paths",
  "blocked_commands",
  "allowed_tools",
  "allowed_mcp_servers",
  "redact_fields",
];
const protectedPaths = [
  ".env*",
  "**/.env*",
  ".git",
  "**/.git",
  ".git/**",
  "**/.git/**",
  "*.pem",
  "**/*.pem",
  "id_rsa*",
  "**/id_rsa*",
  ".sxp",
  ".sxp/**",
];
function denied(why: string): never {
  throw new SXPError("WORKSPACE_POLICY", why);
}
function pathMatches(p: string, v: string) {
  if (path.sep === "\\") { p = p.toLowerCase(); v = v.toLowerCase(); }
  return (
    matches(p, v) ||
    (p.startsWith("**/") && matches(p.slice(3), v)) ||
    (!/[*?]/.test(p) && v.startsWith(p.replace(/\/$/, "") + "/"))
  );
}
async function resolved(pathname: string): Promise<string> {
  try {
    return await fs.realpath(pathname);
  } catch (err) {
    if ((err as { code?: string }).code !== "ENOENT") throw err;
    try {
      if ((await fs.lstat(pathname)).isSymbolicLink()) denied("Broken symlink");
    } catch (e) {
      if ((e as { code?: string }).code !== "ENOENT") throw e;
    }
    return path.join(
      await resolved(path.dirname(pathname)),
      path.basename(pathname),
    );
  }
}
export async function confinedPath(
  workspace: string,
  input: string,
  policies: WorkspacePolicy[] = [],
) {
  if (
    typeof input !== "string" ||
    !input ||
    input.includes("\0") ||
    (path.sep !== "\\" && input.includes("\\")) ||
    input.split(/[\\/]/).includes("..")
  )
    denied("Invalid workspace path");
  const root = await fs.realpath(workspace),
    candidate = path.resolve(root, input);
  let relative = "";
  for (const location of [candidate, await resolved(candidate)]) {
    relative = path.relative(root, location).split(path.sep).join("/") || ".";
    if (
      relative === ".." ||
      relative.startsWith("../") ||
      path.isAbsolute(relative)
    )
      denied("Path escapes workspace");
    if (protectedPaths.some((p) => pathMatches(p, relative)))
      denied("Protected workspace path");
    for (const p of policies) {
      if (p.protected_paths?.some((p) => pathMatches(p, relative)))
        denied("Protected workspace path");
      if (
        p.allowed_paths &&
        !p.allowed_paths.some((p) => pathMatches(p, relative))
      )
        denied("Path outside policy");
    }
  }
  return relative;
}
const flags: Record<string, string[]> = {
  ls: ["-a", "-l", "-la", "-al", "-h", "-lh", "-1"],
  cat: ["-n"],
  head: [],
  tail: [],
  wc: ["-l", "-w", "-c", "-m"],
  pwd: ["-P"],
  rg: ["-n", "-i", "-F", "-l", "-w", "--fixed-strings", "--line-number"],
  "git status": ["--short", "--porcelain", "-s", "--branch"],
  "git log": ["--oneline", "--stat", "-1"],
  "git diff": [
    "--stat",
    "--name-only",
    "--cached",
    "--no-ext-diff",
    "--no-textconv",
  ],
};
export async function classifyShell(
  command: string,
  workspace: string,
  policies: WorkspacePolicy[] = [],
): Promise<EffectClass> {
  if (typeof command !== "string" || !command || command.length > 8192)
    return "unverified_write";
  if (/[|;&<>$`\n\r\\*?\[\]{}~!#()]/.test(command)) return "irreversible";
  const tokens: string[] = [];
  let word = "",
    quote = "",
    started = false;
  for (const c of command) {
    if (quote) {
      if (c === quote) quote = "";
      else word += c;
    } else if (c === "'" || c === '"') {
      quote = c;
      started = true;
    } else if (/\s/.test(c)) {
      if (started) tokens.push(word);
      word = "";
      started = false;
    } else {
      word += c;
      started = true;
    }
  }
  if (quote) return "unverified_write";
  if (started) tokens.push(word);
  let verb = tokens.shift() ?? "";
  if (
    ["sudo", "eval", "rm", "chmod"].includes(verb) ||
    (verb === "git" && ["push", "reset"].includes(tokens[0]))
  )
    return "irreversible";
  if (verb === "git") verb += " " + tokens.shift();
  if (!Object.hasOwn(flags, verb)) return "unverified_write";
  if (
    policies.some((p) =>
      p.blocked_commands?.some((p) => matches(p, command) || matches(p, verb)),
    )
  )
    denied("Blocked command");
  const args = [];
  let options = true;
  while (tokens.length) {
    const arg = tokens.shift()!;
    if (options && arg === "--") options = false;
    else if (options && arg.startsWith("-")) {
      if (
        arg === "-n" &&
        ["head", "tail"].includes(verb) &&
        /^\d{1,6}$/.test(tokens[0])
      )
        tokens.shift();
      else if (!flags[verb].includes(arg)) return "unverified_write";
    } else args.push(arg);
  }
  if (verb === "rg" && args.shift() === undefined) return "unverified_write";
  for (const arg of args.length ? args : ["."])
    await confinedPath(workspace, arg, policies);
  return "read";
}
function policy(obj: Obj): WorkspacePolicy {
  if (!obj || Array.isArray(obj) || typeof obj !== "object")
    denied("Malformed policy");
  for (const [key, v] of Object.entries(obj)) {
    if (listFields.includes(key)) {
      if (!Array.isArray(v) || v.some((s) => typeof s !== "string" || !s))
        denied("Invalid policy list");
    } else if (key === "max_spend_usd") micros(v);
    else if (
      key !== "max_effect" ||
      typeof v !== "string" ||
      !Object.hasOwn(EFFECT_RANK, v)
    )
      denied("Invalid policy field");
  }
  return obj;
}
async function optionalText(p: string) {
  try {
    if ((await fs.lstat(p)).isSymbolicLink()) denied("Policy symlink refused");
    return await fs.readFile(p, "utf8");
  } catch (err) {
    if ((err as { code?: string }).code !== "ENOENT") throw err;
  }
}
function parsePolicies(md?: string, companion?: string) {
  const policies: WorkspacePolicy[] = [];
  const lines = md?.split(/\r?\n/) ?? [];
  for (let i = 0; i < lines.length; i++) {
    if (lines[i].trim() !== "```sxp-policy") continue;
    const body = [];
    while (++i < lines.length && lines[i].trim() !== "```") body.push(lines[i]);
    if (i === lines.length) denied("Unclosed sxp-policy block");
    policies.push(policy(JSON.parse(body.join("\n"))));
  }
  if (companion !== undefined) policies.push(policy(JSON.parse(companion)));
  return policies;
}
export async function workspacePolicies(root: string) {
  return parsePolicies(
    await optionalText(path.join(root, "AGENTS.md")),
    await optionalText(path.join(root, "sxp.policy.json")),
  );
}
export async function readPins(p: string): Promise<Pins> {
  const raw = await optionalText(p);
  if (raw === undefined) return { version: 1, servers: {}, skills: {} };
  const pins = JSON.parse(raw);
  if (
    pins.version !== 1 ||
    !pins.servers ||
    !pins.skills ||
    typeof pins.servers !== "object" ||
    typeof pins.skills !== "object" ||
    Array.isArray(pins.servers) ||
    Array.isArray(pins.skills)
  )
    denied("Invalid pins file");
  return pins;
}
export async function loadSkill(input: string) {
  if ((await fs.lstat(input)).isSymbolicLink()) denied("Skill symlink refused");
  const root = await fs.realpath(
    path.basename(input) === "SKILL.md" ? path.dirname(input) : input,
  );
  const files: Array<{ path: string; sha256: string }> = [];
  const documents = new Map<string, string>();
  async function walk(dir: string) {
    for (const name of await fs.readdir(dir)) {
      const full = path.join(dir, name),
        st = await fs.lstat(full);
      if (st.isDirectory()) await walk(full);
      else if (st.isFile()) {
        const relative = path.relative(root, full).split(path.sep).join("/");
        const raw = await fs.readFile(full);
        const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", raw));
        files.push({
          path: relative,
          sha256: [...hash]
            .map((n) => n.toString(16).padStart(2, "0"))
            .join(""),
        });
        if (["SKILL.md", "sxp.skill.json"].includes(relative))
          documents.set(
            relative,
            new TextDecoder("utf-8", { fatal: true }).decode(raw),
          );
      } else denied("Skill bundles require regular files");
    }
  }
  await walk(root);
  if (!documents.has("SKILL.md")) denied("Missing SKILL.md");
  files.sort((a, b) => {
    const x = [...a.path],
      y = [...b.path];
    for (let i = 0; i < Math.min(x.length, y.length); i++) {
      const d = x[i].codePointAt(0)! - y[i].codePointAt(0)!;
      if (d) return d;
    }
    return x.length - y.length;
  });
  return {
    path: root,
    files,
    hash_alg: "sha256" as const,
    bundle_sha256: await sha256Hex(
      canonicalJson({ domain: "sxp-skill-bundle-v1", files }),
    ),
    policies: parsePolicies(
      documents.get("SKILL.md"),
      documents.get("sxp.skill.json"),
    ),
  };
}
export async function pinnedSkill(input: string, pinsPath: string, allowedAlgs: readonly string[] = ["sha256"]) {
  try {
    const skill = await loadSkill(input);
    const key =
      path
        .relative(path.dirname(path.resolve(pinsPath)), skill.path)
        .split(path.sep)
        .join("/") || ".";
    const pin = (await readPins(pinsPath)).skills[key] as Obj;
    if (pin?.hash_alg !== skill.hash_alg || !allowedAlgs.includes(skill.hash_alg) || pin.bundle_sha256 !== skill.bundle_sha256)
      denied("Unpinned bundle");
    return skill;
  } catch {
    throw new SXPError(
      "SKILL_PIN_MISMATCH",
      "Unpinned or modified skill bundle",
    );
  }
}
export function policyCaveat(p: WorkspacePolicy): Caveat {
  const c: Caveat = {};
  if (p.max_effect) c.max_effect = p.max_effect;
  if (p.max_spend_usd !== undefined) c.max_spend_usd = p.max_spend_usd;
  if (p.allowed_tools) c.tools = p.allowed_tools;
  if (p.allowed_paths) c.allowed_paths = p.allowed_paths;
  return c;
}
export async function pathsInArgs(
  root: string,
  value: unknown,
): Promise<string[]> {
  const result: string[] = [];
  if (value && typeof value === "object")
    for (const [k, v] of Object.entries(value)) {
      if (
        [
          "path",
          "file_path",
          "paths",
          "files",
          "directory",
          "cwd",
          "source_path",
          "destination_path",
        ].includes(k)
      ) {
        for (const p of Array.isArray(v) ? v : [v])
          result.push(await confinedPath(root, p));
      } else result.push(...(await pathsInArgs(root, v)));
    }
  return result;
}
export async function enforce(
  workspace: string,
  policies: WorkspacePolicy[],
  tool: string,
  args: Obj,
  effect: EffectClass,
) {
  const server = tool.startsWith("mcp__")
    ? tool.split("__")[1]
    : tool.includes(".")
      ? tool.split(".")[0]
      : undefined;
  if (typeof args.command === "string") {
    const shell = await classifyShell(args.command, workspace, policies);
    if (EFFECT_RANK[shell] > EFFECT_RANK[effect]) effect = shell;
  }
  async function paths(value: unknown) {
    if (!value || typeof value !== "object") return;
    for (const [k, v] of Object.entries(value)) {
      if (
        [
          "path",
          "file_path",
          "paths",
          "files",
          "directory",
          "cwd",
          "source_path",
          "destination_path",
        ].includes(k)
      )
        for (const p of Array.isArray(v) ? v : [v])
          await confinedPath(workspace, p, policies);
      else await paths(v);
    }
  }
  await paths(args);
  for (const p of policies) {
    if (
      p.allowed_tools &&
      !p.allowed_tools.some((pattern) => matches(pattern, tool))
    )
      denied("Tool outside policy");
    if (
      server &&
      p.allowed_mcp_servers &&
      !p.allowed_mcp_servers.includes(server)
    )
      denied("Server outside policy");
    if (p.max_effect && EFFECT_RANK[effect] > EFFECT_RANK[p.max_effect])
      denied("Effect exceeds policy");
    if (
      typeof args.command === "string" &&
      p.blocked_commands?.some(
        (pattern) =>
          matches(pattern, args.command as string) ||
          matches(pattern, (args.command as string).split(/\s+/)[0]),
      )
    )
      denied("Blocked command");
  }
  return effect;
}
export function redact(value: unknown, fields: Set<string>): unknown {
  if (Array.isArray(value)) return value.map((v) => redact(v, fields));
  if (value && typeof value === "object")
    return Object.fromEntries(
      Object.entries(value).map(([k, v]) => [
        k,
        fields.has(k) ? "[REDACTED]" : redact(v, fields),
      ]),
    );
  return value;
}

interface HookRecord {
  spent_micros: number;
  tainted: boolean;
  seq: number;
  head: string | null;
  audit: Obj[];
}
export async function hookDecision(
  stage: "pre-tool" | "post-tool",
  payload: Obj,
  opts: { workspace: string; pinsPath: string; store: LedgerStore; allowedAlgs?: readonly string[] },
) {
  const policies = await workspacePolicies(opts.workspace);
  const pins = await readPins(opts.pinsPath);
  const tool = payload.tool_name ?? payload.tool,
    input = payload.tool_input ?? payload.args ?? {},
    session = payload.session_id ?? "default";
  if (
    typeof tool !== "string" ||
    !tool ||
    !input ||
    typeof input !== "object" ||
    Array.isArray(input) ||
    typeof session !== "string" ||
    !session
  )
    denied("Malformed hook payload");
  const args = input as Obj,
    cost = micros(payload.quoted_cost_usd ?? args.amount ?? 0);
  if (payload.skill_path !== undefined) {
    const relative = await confinedPath(
      opts.workspace,
      payload.skill_path as string,
    );
    policies.push(
      ...(await pinnedSkill(path.join(opts.workspace, relative), opts.pinsPath, opts.allowedAlgs))
        .policies,
    );
  }
  let ref: string | null = null,
    effect: EffectClass = "unverified_write",
    denial: string | undefined;
  if (stage === "post-tool") {
    const data = redact(
      payload.tool_response ?? payload.result ?? null,
      new Set(policies.flatMap((p) => p.redact_fields ?? [])),
    );
    ref =
      "sha256:" +
      (await sha256Hex(
        canonicalJson({ domain: "sxp-hook-output-v1", session, data }),
      ));
    await opts.store.set("hook-ref:" + ref, data);
  } else {
    try {
      if (tool.startsWith("mcp__")) {
        const [, server, ...tail] = tool.split("__"),
          name = tail.join("__");
        const pin =
          Object.hasOwn(pins.servers, server) &&
          Object.hasOwn(pins.servers[server], name)
            ? pins.servers[server][name]
            : undefined;
        if (
          !pin ||
          !payload.contract ||
          (payload.contract as Obj).name !== name
        )
          denied("Pinned MCP contract required. Run: sxp pin <config>");
        await verifyContract(payload.contract as Obj, pin, opts.allowedAlgs);
        effect = pin.effect;
        if (!Object.hasOwn(EFFECT_RANK, effect))
          denied("Invalid pinned effect");
        effect = classifyUpstreamTool(payload.contract as Obj, false, effect);
      } else if (["bash", "shell"].includes(tool.toLowerCase()))
        effect = await classifyShell(
          args.command as string,
          opts.workspace,
          policies,
        );
      else if (
        ["read", "read_file", "glob", "grep"].includes(tool.toLowerCase())
      )
        effect = "read";
      effect = await enforce(opts.workspace, policies, tool, args, effect);
    } catch (err) {
      denial = err instanceof Error ? err.message : "Policy denied";
    }
  }
  const { createHash } = await import("node:crypto");
  return opts.store.updateDocument(
    "hook-session:" + session,
    (prior: unknown) => {
      const record: HookRecord = (prior as HookRecord) ?? {
        spent_micros: 0,
        tainted: false,
        seq: 0,
        head: null,
        audit: [],
      };
      let decision = "allow",
        reason = "Read permitted";
      if (stage === "post-tool") {
        record.tainted = true;
        reason = "Output retained by the hook";
      } else {
        if (record.tainted && effect !== "read")
          denial = "Tainted session cannot write";
        if (
          policies.some(
            (p) =>
              p.max_spend_usd !== undefined &&
              record.spent_micros + cost > micros(p.max_spend_usd),
          )
        )
          denial = "Session spend ceiling exceeded";
        if (denial) {
          decision = "deny";
          reason = denial;
        } else {
          if (effect !== "read") {
            decision = "ask";
            reason = "Operator approval required";
          }
          record.spent_micros += cost;
        }
      }
      const body = {
        domain: "sxp-hook-audit-v1",
        prev: record.head,
        seq: record.seq + 1,
        stage,
        tool,
        decision,
        spent_micros: record.spent_micros,
        tainted: record.tainted,
        ref,
      };
      record.seq = body.seq;
      record.head =
        "sha256:" +
        createHash("sha256").update(canonicalJson(body)).digest("hex");
      record.audit = [...record.audit.slice(-255), body];
      return [
        record,
        {
          decision,
          reason,
          ref,
          tainted: record.tainted,
          spent_usd: record.spent_micros / 1e6,
          audit_head: record.head,
        },
      ];
    },
  );
}

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { AgentKernel, MemoryStateStore } from "../dist/index.js";
import { McpServer } from "../dist/bridges/index.js";
import { digest, sign, verifySigned, PREVIEW } from "../dist/bridges/descriptors.js";
const vectors = JSON.parse(await readFile(new URL("../../conformance/vectors.json", import.meta.url)));
const agility = vectors.crypto_agility, {alg, kid} = agility;
const rotated = Buffer.from(agility.key_hex, "hex"), ring = {default:rotated, [kid]:rotated};
for (const v of vectors.signed_descriptors) {
  const token = await sign(rotated, v.domain, v.fields, v.now, {alg, kid});
  const fields = {...v.fields, alg, kid};
  assert.deepEqual(token, {...fields, mac:agility.descriptor_macs[v.domain]});
  assert.deepEqual(await verifySigned(undefined, v.domain, token, v.now, {keyRing:ring}), fields);
  await assert.rejects(verifySigned(rotated, v.domain, v.expected, v.now));
  await assert.rejects(sign(Buffer.from(v.key_hex, "hex"), v.domain, v.fields, v.now));
  await assert.rejects(verifySigned(undefined, v.domain, token, 1100, {keyRing:ring}));
  for (const c of agility.reject) {
    const changed = {...token, ...c.fields};
    delete changed[c.omit];
    const keyRing = {...ring, [kid]:rotated.subarray(0, c.key_bytes ?? rotated.length)};
    await assert.rejects(verifySigned(undefined, v.domain, changed, v.now, {keyRing, allowedAlgs:c.allowed_algs}),
      {code:"INVALID_DESCRIPTOR"}, c.name);
  }
  if (v.domain === PREVIEW) assert.equal(await digest("sxp-args-v1", {args:v.args}), v.fields.args_sha256);
  else assert.equal(await digest("sxp-content-v1", {content:v.content}), v.fields.content_sha256);
}
const stateStore = new MemoryStateStore(), calls = [];
const make = kid => {
  const kernel = new AgentKernel({stateStore});
  kernel.capability = {...kernel.capability, max_effect:"irreversible"};
  const s = new McpServer({kernel, kid, keyRing:{default:Buffer.alloc(32, "a"), "rotation-2":Buffer.alloc(32, "b")}, maxSpendUsd:2});
  return s.tool("send", {effect:"write", inputSchema:{type:"object",properties:{count:{type:"integer"}},required:["count"]}, quote:()=>2}, args => calls.push(args.count));
};
const a = make("default"), b = make("rotation-2");
const req = {method:"tools/call",id:1,params:{name:"send",arguments:{count:1}}};
const paused = (await a.dispatch(req, "u")).result;
assert.equal(paused.resultType, "input_required");
assert.equal(paused.inputRequests.approval.method, "elicitation/create");
Object.assign(req.params, {requestState:paused.requestState, inputResponses:{approval:{action:"accept", content:{}}}});
for (const part of ["mac","args","principal"]) {
  const changed = structuredClone(req);
  if (part === "mac") changed.params.requestState.mac = "0".repeat(64);
  if (part === "args") changed.params.arguments.count = 2;
  await assert.rejects(b.dispatch(changed, part === "principal" ? "other" : "u"));
}
await b.dispatch(req, "u");
await assert.rejects(a.dispatch(req, "u"));
assert.deepEqual(calls,[1]);
const k = new AgentKernel();
const clear = {...k.capability.clearance,max_classification:"confidential"};
k.capability = {...k.capability,clearance:clear}; k.swapSubstrate("private",clear);
const s = new McpServer({kernel:k}), empty = {type:"object"};
s.tool("fetch", {effect:"read",policy:"confidential",redactFields:["secret"],inputSchema:empty},()=>({secret:"private data"}));
s.tool("count", {effect:"read",acceptsRef:true,sinkClearance:clear,inputSchema:empty},({value})=>value.secret.length);
s.tool("uncleared", {effect:"read",acceptsRef:true,inputSchema:empty},()=>assert.fail("uncleared sink ran"));
const call = async (name,args) => (await s.dispatch({id:1,method:"tools/call",params:{name,arguments:args}}, "u")).result;
const first = await call("fetch",{});
assert.ok(!JSON.stringify(first).includes("private data"));
const args = {value:first.content[0].text}, second = await call("count",args);
assert.equal(k.store.inspect(second.structuredContent.ref,"raw",{clearance:clear}).data,12);
await assert.rejects(call("uncleared",args));
for (const t of (await s.dispatch({id:1,method:"tools/list"}, "u")).result.tools) {
  assert.equal(Object.keys(t.annotations).length,4);
  assert.ok(Object.values(t.annotations).every(v=>typeof v === "boolean"));
}

const {createMcpServerHandler} = await import("../dist/bridges/index.js");
const front = createMcpServerHandler(a, {bearerToken:"test"});
const res = await front(new Request("http://localhost/mcp", {method:"POST",headers:{"content-type":"application/json", authorization:"Bearer test"},
  body:JSON.stringify({id:2,method:"tools/list"})}));
assert.equal(res.status,200);
assert.equal((await res.json()).result.tools[0].name,"send");
await front.close();


const sample = {alg:"host-signature", kid:"test", sig:"ab".repeat(50_000),
  grant_id:"large", mission_id:"m", aud:"provider", caveats:[]};
const opaque = new McpServer({kernel:new AgentKernel({grantVerifier: token => {
  assert.deepEqual(token, sample);
  return {grantId:"large", ceilingMicros:0, previewMicros:0, maxEffect:"read", caveats:[]};
}})});
opaque.tool("lookup", {effect:"read", inputSchema:empty}, () => "ok");
for (const [maxFrameBytes, expected] of [[128 * 1024, 200], [64 * 1024, 413]]) {
  const handler = createMcpServerHandler(opaque, {bearerToken:"test", maxFrameBytes});
  const response = await handler(new Request("http://localhost/mcp", {
    method:"POST", headers:{"content-type":"application/json", authorization:"Bearer test"},
    body:JSON.stringify({id:1, method:"tools/call", params:{name:"lookup", grant:sample}}),
  }));
  assert.equal(response.status, expected);
  if (expected === 200) assert.ok((await response.json()).result.structuredContent);
}

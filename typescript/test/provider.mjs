import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { AgentKernel, MemoryStateStore } from "../dist/index.js";
import { McpServer } from "../dist/bridges/index.js";
import { digest, sign, verifySigned, PREVIEW } from "../dist/bridges/descriptors.js";
const vectors = JSON.parse(await readFile(new URL("../../conformance/vectors.json", import.meta.url)));
for (const v of vectors.signed_descriptors) {
  const key = Buffer.from(v.key_hex, "hex");
  assert.deepEqual(await sign(key, v.domain, v.fields, v.now), v.expected);
  assert.deepEqual(await verifySigned(key, v.domain, v.expected, v.now), v.fields);
  await assert.rejects(verifySigned(key, v.domain, v.expected, 1100));
  if (v.domain === PREVIEW) assert.equal(await digest("sxp-args-v1", {args:v.args}), v.fields.args_sha256);
  else assert.equal(await digest("sxp-content-v1", {content:v.content}), v.fields.content_sha256);
}
const stateStore = new MemoryStateStore(), calls = [];
const make = () => {
  const kernel = new AgentKernel({stateStore});
  kernel.capability = {...kernel.capability, max_effect:"irreversible"};
  const s = new McpServer({kernel, signingKey:Buffer.from("fixture"), maxSpendUsd:2});
  return s.tool("send", {effect:"write", inputSchema:{type:"object",properties:{count:{type:"integer"}},required:["count"]}, quote:()=>2}, args => calls.push(args.count));
};
const a = make(), b = make();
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

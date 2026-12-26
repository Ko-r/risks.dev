// Thorough test of a running server: every guide, every subject and bad input,
// on both the full and the defensive library. Read-only.
// Usage: npm run test:live            (tests https://risks.dev)
//        npm run test:live -- http://127.0.0.1:8787
//        npm run test:live -- --part=full   (or defense, or site: run all three side by side to save time)
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { TOOLS } from "../src/tools.js";

const cli = process.argv.slice(2);
const PARTS = ["full", "defense", "site"];
const only = cli.find((a) => a.startsWith("--part="))?.slice("--part=".length);
if (only !== undefined && !PARTS.includes(only)) {
  console.error(`Unknown part "${only}". Use ${PARTS.join(", ")}, or leave it out to run everything.`);
  process.exit(2);
}
const runs = (part) => only === undefined || only === part;
const ORIGIN = (cli.find((a) => !a.startsWith("--")) || "https://risks.dev").replace(/\/$/, "");
const root = new URL("../", import.meta.url);
const read = (path) => readFile(new URL(path, root), "utf8");
const all = JSON.parse(await read("src/skills-index.json")).skills;
const approved = new Set(JSON.parse(await read("src/defense-guides.json")));

let pass = 0, fail = 0;
const check = (label, problems) => {
  const bad = Array.isArray(problems) ? problems : problems ? [] : ["failed"];
  if (!bad.length) { pass++; console.log(`  ok   ${label}`); }
  else { fail++; console.log(`  FAIL ${label}: ${bad.length} (${bad.slice(0, 5).join("; ")})`); }
};
const send = (path, body, headers = {}) =>
  fetch(ORIGIN + path, {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json, text/event-stream", ...headers },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
const callMessage = (name, args, id = 1) => ({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args } });
// Sends many messages of one kind, 10 to a request. Returns the replies in order.
async function askAll(path, method, paramsList) {
  const out = [];
  for (let i = 0; i < paramsList.length; i += 10) {
    const res = await send(path, paramsList.slice(i, i + 10).map((params, n) => ({ jsonrpc: "2.0", id: n + 1, method, params })));
    if (!res.ok) throw new Error(`${path} ${method} returned HTTP ${res.status}`);
    out.push(...(await res.json()).sort((a, b) => a.id - b.id));
  }
  return out;
}
const callAll = async (path, name, argsList) =>
  (await askAll(path, "tools/call", argsList.map((args) => ({ name, arguments: args })))).map((r) => r.result);
const addressOf = (g) => ({ uri: `skill://${g.name}/SKILL.md` });
const textOf = (r) => r?.content?.[0]?.text ?? "";
const namesIn = (r) => [...textOf(r).matchAll(/^- (\S+) \[/gm)].map((m) => m[1]);

for (const [part, path, guides] of [["full", "/mcp", all], ["defense", "/defense/mcp", all.filter((s) => approved.has(s.name))]]) {
  if (!runs(part)) continue;
  console.log(`\n${ORIGIN}${path} (${guides.length} guides)`);
  const offered = new Set(guides.map((g) => g.name));

  const started = await (await send(path, { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "live-test", version: "1" } } })).json();
  check("starts a session", Boolean(started.result?.serverInfo?.name && ["tools", "resources", "prompts"].every((k) => started.result.capabilities[k])));
  const { tools } = (await (await send(path, { jsonrpc: "2.0", id: 1, method: "tools/list" })).json()).result;
  check(`offers the ${TOOLS.length} tools in this project, all read-only`, JSON.stringify(tools) === JSON.stringify(TOOLS) && tools.every((t) => t.title && t.annotations.readOnlyHint === true));

  const texts = await callAll(path, "get_skill", guides.map((g) => ({ name: g.name })));
  const files = await Promise.all(guides.map((g) => read(`public/skills/${g.name}/SKILL.md`)));
  check("opens every guide, text matches the file", guides.filter((g, i) => texts[i].isError || textOf(texts[i]) !== files[i].replace(/^\uFEFF/, "")).map((g) => g.name));

  const read1 = await askAll(path, "resources/read", guides.map(addressOf));
  check("every guide opens by address", guides.filter((g, i) => read1[i].result?.contents[0].text !== textOf(texts[i])).map((g) => g.name));
  const details = await askAll(path, "skills/get", guides.map(addressOf));
  check("every guide's size and SHA-256 are right", guides.filter((g, i) => {
    const bytes = Buffer.from(textOf(texts[i]), "utf8");
    const [file] = details[i].result?.skill.resources ?? [];
    return file?.size !== bytes.length || file.digest !== `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
  }).map((g) => g.name));

  const hits = await callAll(path, "search_skills", guides.map((g) => ({ query: g.name.replaceAll("-", " ") })));
  check("search finds every guide by its title", guides.filter((g, i) => !namesIn(hits[i]).includes(g.name)).map((g) => g.name));
  check("every search result can be opened", [...new Set(hits.flatMap(namesIn))].filter((n) => !offered.has(n)));

  const counts = {};
  for (const g of guides) counts[g.subdomain] = (counts[g.subdomain] || 0) + 1;
  const [list] = await callAll(path, "list_subdomains", [{}]);
  const listed = Object.fromEntries([...textOf(list).matchAll(/^(.+) \((\d+)\)$/gm)].map((m) => [m[1], +m[2]]));
  check("subject list and counts are right", Object.keys({ ...counts, ...listed }).filter((s) => counts[s] !== listed[s]));
  const subjects = Object.keys(counts);
  const bySubject = await callAll(path, "search_skills", subjects.map((s) => ({ query: "security", subdomain: s, limit: 25 })));
  check("filtering works for every subject", subjects.filter((s, i) => {
    const found = namesIn(bySubject[i]);
    return found.length !== Math.min(25, counts[s]) || found.some((n) => guides.find((g) => g.name === n).subdomain !== s);
  }));

  const limits = [[1, 1], [25, 25], ["3", 3], [null, 8]];
  const limited = await callAll(path, "search_skills", limits.map(([limit]) => ({ query: "security cloud detection", limit })));
  check("result limits hold", limits.filter(([, want], i) => namesIn(limited[i]).length !== want).map(([l]) => `limit ${l}`));

  const tag = guides[0].tags[0].toLowerCase();
  const id = guides.find((g) => g.mitre_attack.length).mitre_attack[0];
  const [tags, ids, near] = [
    (await callAll(path, "list_tags", [{ query: tag, limit: 200 }]))[0], (await callAll(path, "list_techniques", [{ query: id, limit: 200 }]))[0],
    await callAll(path, "related_skills", guides.map((g) => ({ name: g.name }))),
  ];
  const line = (value, valuesOf) => `${value} (${guides.filter((g) => valuesOf(g).includes(value)).length})`;
  check("tag counts are right", textOf(tags).split("\n").includes(line(tag, (g) => g.tags.map((t) => t.toLowerCase()))));
  check("technique counts are right", textOf(ids).split("\n").includes(line(id, (g) => g.mitre_attack)));
  check("every guide has related guides, and all of them can be opened", guides.filter((g, i) => !namesIn(near[i]).length || namesIn(near[i]).some((n) => n === g.name || !offered.has(n))).map((g) => g.name));

  const { prompts } = (await (await send(path, { jsonrpc: "2.0", id: 1, method: "prompts/list" })).json()).result;
  const filled = await askAll(path, "prompts/get", prompts.map((p) => ({ name: p.name, arguments: Object.fromEntries(p.arguments.map((a) => [a.name, "Windows servers"])) })));
  check("every ready-made prompt works", prompts.length < 6 ? ["some are missing"] : prompts.filter((p, i) => !filled[i].result?.messages[0].content.text).map((p) => p.name));

  // Bad input must give a clear message, never a crash or an internal error.
  const bad = [
    ["search_skills", {}], ["search_skills", { query: "" }], ["search_skills", { query: "   " }], ["search_skills", { query: 123 }],
    ["search_skills", { query: ["a"] }], ["search_skills", { query: { a: 1 } }], ["search_skills", { query: null }], ["search_skills", { query: true }],
    ["search_skills", { query: "kubernetes ".repeat(2000) }],
    ["search_skills", { query: "cloud", subdomain: 5 }], ["search_skills", { query: "cloud", subdomain: "nope" }],
    ["get_skill", {}], ["get_skill", { name: "nope" }], ["get_skill", { name: 5 }], ["get_skill", { name: ["x"] }], ["get_skill", { name: "../../LICENSE.txt" }],
    ["get_skill", { name: "__proto__" }], ["get_skill", { name: "Operating-Sliver-C2" }],
    ...[0, -5, 26, 2.9, "x", true, [3]].map((limit) => ["search_skills", { query: "cloud", limit }]), ["search_skills", { query: "find a security guide" }],
    ["list_tags", { limit: 201 }], ["list_tags", { query: 5 }], ["list_techniques", { framework: "nope" }], ["related_skills", { name: "nope" }], ["related_skills", {}],
  ];
  const badReplies = [];
  for (const [name, args] of bad) {
    const res = await send(path, callMessage(name, args));
    const { result } = await res.json();
    const text = textOf(result);
    if (res.status !== 200 || !text || /Tool error|is not a function|undefined|Cannot read/.test(text) || (!result.isError && !text.startsWith("No matching")))
      badReplies.push(`${name} ${JSON.stringify(args)} -> ${text.slice(0, 60)}`);
  }
  check("bad tool input gets a clear message", badReplies);

  const odd = ["'; DROP TABLE x;--", "<script>alert(1)</script>", "日本語", "🔒🔒", "a", "constructor", "x".repeat(500), "zero\u0000byte"];
  const oddReplies = await callAll(path, "search_skills", odd.map((query) => ({ query })));
  check("odd searches are handled", odd.filter((q, i) => !textOf(oddReplies[i]) || /Tool error/.test(textOf(oddReplies[i]))).map((q) => q.slice(0, 20)));

  // Protocol edge cases: [label, body, expected status, expected error code]
  const protocol = [
    ["broken JSON", "{bad", 400, -32700], ["empty body", "", 400, -32700], ["null", "null", 400, -32600], ["number", "5", 400, -32600],
    ["empty batch", "[]", 400, -32600],     ["batch of 11", Array(11).fill({ jsonrpc: "2.0", id: 1, method: "ping" }), 400, -32600],
    ["no version", { id: 1, method: "ping" }, 200, -32600], ["unknown method", { jsonrpc: "2.0", id: 1, method: "nope" }, 200, -32601],
    ["missing params", { jsonrpc: "2.0", id: 1, method: "tools/call" }, 200, -32602], ["unknown tool", callMessage("no_such_tool", {}), 200, -32602],
    ["unknown prompt", { jsonrpc: "2.0", id: 1, method: "prompts/get", params: { name: "nope" } }, 200, -32602],
    ["unknown address", { jsonrpc: "2.0", id: 1, method: "resources/read", params: { uri: "skill://nope/SKILL.md" } }, 200, -32602],
    ["unknown skill", { jsonrpc: "2.0", id: 1, method: "skills/get", params: { uri: "skill://nope/SKILL.md" } }, 200, -32602],
    ["made-up cursor", { jsonrpc: "2.0", id: 1, method: "tools/list", params: { cursor: "x" } }, 200, -32602],
  ];
  const wrong = [];
  for (const [label, body, status, code] of protocol) {
    const res = await send(path, body);
    const raw = await res.text();
    let got; try { got = JSON.parse(raw).error?.code; } catch { got = raw.slice(0, 30) || "empty"; }
    if (res.status !== status || got !== code) wrong.push(`${label}: ${res.status} ${got}`);
  }
  check("protocol errors follow the standard", wrong);
  check("notifications get 202", (await send(path, { jsonrpc: "2.0", method: "notifications/initialized" })).status === 202);
  check("GET is refused with 405", (await fetch(ORIGIN + path)).status === 405);

  const VERSION = "2026-07-28";
  const meta = { "io.modelcontextprotocol/protocolVersion": VERSION, "io.modelcontextprotocol/clientCapabilities": {} };
  const modern = async (method, params = {}) => {
    const res = await send(path, { jsonrpc: "2.0", id: 1, method, params: { ...params, _meta: meta } },
      { "mcp-protocol-version": VERSION, "mcp-method": method, ...(method === "resources/read" && { "mcp-name": params.uri }) });
    return (await res.json()).result;
  };
  const discover = await modern("server/discover");
  check(`speaks MCP ${VERSION}`, Boolean(discover?.supportedVersions.includes(VERSION) && discover.capabilities.extensions["io.modelcontextprotocol/skills"]));
  const { skills } = await modern("skills/list");
  const opened = await Promise.all(skills.map((s) => modern("resources/read", { uri: s.uri })));
  check("every listed skill opens", !skills.length ? ["none are listed"] : skills.filter((s, i) => Buffer.byteLength(opened[i]?.contents[0].text ?? "") !== s.resources[0].size).map((s) => s.uri));

  const burst = await Promise.all(Array.from({ length: 40 }, () => send(path, callMessage("search_skills", { query: "ransomware" })).then(async (r) => (r.status === 200 && namesIn((await r.json()).result).length === 8 ? null : `HTTP ${r.status}`))));
  check("40 requests at once all work", burst.filter(Boolean));
}

if (runs("site")) {
  const card = await (await fetch(`${ORIGIN}/.well-known/agent-card.json`)).json();
  const a2a = await send(new URL(card.supportedInterfaces[0].url).pathname,
    { jsonrpc: "2.0", id: 1, method: "SendMessage", params: { message: { messageId: "1", role: "ROLE_USER", parts: [{ text: "phishing" }] } } });
  check("A2A agent card leads to a working agent", (await a2a.json()).result?.message.parts[0].text.includes("phishing"));

  const hidden = all.filter((s) => !approved.has(s.name));
  const refused = await callAll("/defense/mcp", "get_skill", hidden.map((s) => ({ name: s.name })));
  const [byAddress, asSkill] = [await askAll("/defense/mcp", "resources/read", hidden.map(addressOf)), await askAll("/defense/mcp", "skills/get", hidden.map(addressOf))];
  console.log("");
  check("defensive library refuses every left-out guide", hidden.filter((s, i) => !refused[i].isError || !byAddress[i].error || !asSkill[i].error).map((s) => s.name));

  const pages = [...(await read("public/sitemap.xml")).matchAll(/<loc>https:\/\/risks\.dev([^<]*)/g)].map((m) => m[1]);
  const missing = [];
  for (let i = 0; i < pages.length; i += 20) {
    await Promise.all(pages.slice(i, i + 20).map(async (p) => {
      const res = await fetch(ORIGIN + p);
      const html = await res.text();
      if (res.status !== 200 || !html.includes("</html>")) missing.push(`${p} ${res.status}`);
    }));
  }
  check(`all ${pages.length} website pages load`, missing);
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exitCode = fail ? 1 : 0;

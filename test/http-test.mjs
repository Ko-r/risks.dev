// HTTP-level test of the real Worker fetch handler, in-process (no deploy).
// Uses node's global Request/Response. A fake ASSETS binding reads skill
// text from public/skills so get_skill can be exercised too.
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { parse } from "yaml";
import worker from "../src/index.js";
import { TOOLS } from "../src/tools.js";
import index from "../src/skills-index.json" with { type: "json" };

const here = dirname(fileURLToPath(import.meta.url));
const lib = process.argv[2] || join(here, "..", "public");

// Minimal static-assets stub: fetch(Request) -> Response
const fakeAssets = {
  async fetch(request) {
    let path = decodeURIComponent(new URL(request.url).pathname);
    if (path === "/") path = "/index.html";
    if (path === "/404") path = "/404.html";
    try {
      return new Response(await readFile(join(lib, path), "utf8"));
    } catch {
      return new Response("Not found", { status: 404 });
    }
  },
};

let pass = 0, fail = 0;
function check(label, cond, detail = "") {
  if (cond) { pass++; console.log(`  ok   ${label}`); }
  else { fail++; console.log(`  FAIL ${label} ${detail}`); }
}
const post = (body, env = { ASSETS: fakeAssets }, headers = {}) =>
  worker.fetch(
    new Request("https://x/mcp", {
      method: "POST",
      headers: { "content-type": "application/json", ...headers },
      body: JSON.stringify(body),
    }),
    env
  );

// health
let res = await worker.fetch(new Request("https://x/health"), { ASSETS: fakeAssets });
let j = await res.json();
check("health 200 + skill count", res.status === 200 && j.skills === index.total, `status ${res.status}`);
check("health credits the skills source", j.source?.license === "Apache-2.0" && j.source?.url);
check("CORS header present", res.headers.get("access-control-allow-origin") === "*");

// website
const get = (path, headers = {}) =>
  worker.fetch(new Request(`https://x${path}`, { headers }), { ASSETS: fakeAssets });
res = await get("/");
const html = await res.text();
check("homepage is HTML with current counts", html.includes("<h1>") && html.includes(`${j.skills} step-by-step`));
check("homepage links to the discovery files", res.headers.get("link")?.includes("/mcp/server-card"));
res = await get("/", { accept: "text/markdown" });
check("homepage is Markdown on request",
  res.headers.get("content-type").startsWith("text/markdown") && /^---\nagent:\n[^]*?\n---\n\n# risks\.dev/.test(await res.text()));
res = await get("/nope", { accept: "text/html" });
check("unknown page is a 404 page", res.status === 404 && (await res.text()).includes("Page not found"));

// search for agents
res = await get("/.well-known/search?q=kubernetes+audit+log");
let text = await res.text();
check("agent search returns Markdown results",
  res.status === 200 && res.headers.get("content-type").startsWith("text/markdown") && res.headers.get("accept-query") &&
  text.startsWith("# Search results") && text.includes("https://risks.dev/skills/analyzing-kubernetes-audit-logs/SKILL.md"));
check("agent search needs a query", (await get("/.well-known/search")).status === 400);
check("agent search rejects long queries", (await get(`/.well-known/search?q=${"a".repeat(501)}`)).status === 400);
check("agent search ignores filler words", (await (await get("/.well-known/search?q=the+security")).text()).includes("No matching guides"));
const query = (type, body) =>
  worker.fetch(new Request("https://x/.well-known/search", { method: "QUERY", headers: { "content-type": type }, body }), { ASSETS: fakeAssets });
check("agent search accepts QUERY",
  (await (await query("application/json", '{"q":"phishing"}')).text()).includes("## [") &&
  (await (await query("text/plain", "phishing")).text()).includes("## ["));
check("agent search handles bad JSON", (await query("application/json", "{")).status === 400);

// agent skills index
j = await (await fakeAssets.fetch(new Request("https://x/.well-known/agent-skills/index.json"))).json();
const digestOf = async (s) => `sha256:${createHash("sha256").update(await readFile(join(lib, s.url))).digest("hex")}`;
check("skills index lists every guide", j.skills.length === index.total && j.$schema.endsWith("/0.2.0/schema.json"));
check("skills index entries are valid",
  j.skills.every((s) => /^[a-z0-9]+(-[a-z0-9]+)*$/.test(s.name) && s.name.length <= 64 && s.description && s.description.length <= 1024));
check("skills index digests match the files",
  (await Promise.all(j.skills.map(async (s) => s.digest === (await digestOf(s))))).every(Boolean));

// discovery
res = await get("/mcp/server-card");
j = await res.json();
check("server card is valid",
  res.headers.get("content-type") === "application/mcp-server-card+json" &&
  /^[a-z.]+\/[a-z-]+$/.test(j.name) && j.description.length <= 100 && j.version &&
  j.remotes[0].url === "https://risks.dev/mcp");
res = await get("/.well-known/ai-catalog.json");
j = await res.json();
check("AI catalog lists the server card", j.entries[0].url === "https://risks.dev/mcp/server-card");

// defensive library
const defense = async (method, params) =>
  (await (await worker.fetch(
    new Request("https://x/defense/mcp", { method: "POST", body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) }),
    { ASSETS: fakeAssets })).json()).result;
const defenseTool = (name, args) => defense("tools/call", { name, arguments: args });
const guidesIn = (r) => [...r.content[0].text.matchAll(/^- (\S+) \[/gm)].map((m) => m[1]);
const approved = JSON.parse(await readFile(join(here, "../src/defense-guides.json"), "utf8"));
const all = JSON.parse(await readFile(join(here, "../src/skills-index.json"), "utf8")).skills.map((s) => s.name);
check("defense list has only real, unique guides",
  new Set(approved).size === approved.length && approved.every((n) => all.includes(n)) && approved.length < all.length);
check("defense server has its own name", (await defense("initialize", {})).serverInfo.name === "security-guides-defense");
check("defense reads an approved guide",
  (await defenseTool("get_skill", { name: "analyzing-kubernetes-audit-logs" })).content[0].text.includes("Kubernetes"));
const left = all.filter((n) => !approved.includes(n));
const blocked = await Promise.all(left.map((name) => defenseTool("get_skill", { name })));
check("defense refuses every left-out guide", blocked.every((r) => r.isError && r.content[0].text.startsWith("No guide named")));
const found = await Promise.all(left.map((name) => defenseTool("search_skills", { query: name.replaceAll("-", " "), limit: 25 })));
const listed = found.flatMap(guidesIn);
check("defense search never lists a left-out guide", listed.length > 0 && listed.every((n) => approved.includes(n)));
const counts = (await defenseTool("list_subdomains", {})).content[0].text;
check("defense subject counts match", [...counts.matchAll(/\((\d+)\)/g)].reduce((t, m) => t + +m[1], 0) === approved.length);
const near = await Promise.all(approved.map((name) => defenseTool("related_skills", { name, limit: 10 })));
check("defense related guides are all approved", near.every((r) => !r.isError && guidesIn(r).every((n) => approved.includes(n))));
check("defense won't start from a left-out guide",
  (await Promise.all(left.map((name) => defenseTool("related_skills", { name })))).every((r) => r.isError && r.content[0].text.startsWith("No guide named")));
// Tags and technique IDs that only left-out guides carry must not show up either.
const guides = JSON.parse(await readFile(join(here, "../src/skills-index.json"), "utf8")).skills;
const expectedCounts = (valuesOf) => {
  const n = {};
  for (const g of guides) if (approved.includes(g.name)) for (const v of new Set(valuesOf(g))) n[v] = (n[v] || 0) + 1;
  return n;
};
const countsIn = async (tool, valuesOf, args = {}) => {
  // A tag or ID can hold only these characters, so searching for each covers them all.
  const shown = {};
  for (const c of "abcdefghijklmnopqrstuvwxyz0123456789") {
    const { text } = (await defenseTool(tool, { ...args, query: c, limit: 200 })).content[0];
    for (const [, value, n] of text.matchAll(/^(.+) \((\d+)\)$/gm)) shown[value] = +n;
  }
  const real = expectedCounts(valuesOf);
  return Object.entries(shown).length > 10 && Object.entries(shown).every(([value, n]) => real[value] === n);
};
check("defense tags are only counted from approved guides", await countsIn("list_tags", (g) => g.tags.map((t) => t.toLowerCase())));
check("defense techniques are only counted from approved guides", await countsIn("list_techniques", (g) => g.mitre_attack));

// OPTIONS preflight
res = await worker.fetch(new Request("https://x/mcp", { method: "OPTIONS" }), { ASSETS: fakeAssets });
check("OPTIONS preflight 204", res.status === 204);

// GET /mcp -> 405
res = await worker.fetch(new Request("https://x/mcp", { method: "GET" }), { ASSETS: fakeAssets });
check("GET /mcp is 405", res.status === 405);

// tools/call search over HTTP
res = await post({ jsonrpc: "2.0", id: 1, method: "tools/call",
  params: { name: "search_skills", arguments: { query: "kubernetes container escape" } } });
j = await res.json();
check("HTTP search_skills ok", res.status === 200 && j.result?.content?.[0]?.text?.length > 0,
  (j.result?.content?.[0]?.text || "").slice(0, 100));

// get_skill reads via the assets stub
res = await post({ jsonrpc: "2.0", id: 2, method: "tools/call",
  params: { name: "get_skill", arguments: { name: "abusing-dpapi-for-credential-access" } } });
j = await res.json();
check("HTTP get_skill reads from static assets", (j.result?.content?.[0]?.text || "").includes("DPAPI"));

// batch
res = await post([
  { jsonrpc: "2.0", id: 1, method: "ping" },
  { jsonrpc: "2.0", method: "notifications/initialized" },
  { jsonrpc: "2.0", id: 2, method: "tools/list" },
]);
j = await res.json();
check("batch drops the notification, keeps 2 replies", Array.isArray(j) && j.length === 2);

// parse error
res = await worker.fetch(new Request("https://x/mcp", {
  method: "POST", headers: { "content-type": "application/json" }, body: "{bad",
}), { ASSETS: fakeAssets });
j = await res.json();
check("bad JSON -> -32700", res.status === 400 && j.error?.code === -32700);

// auth gate
res = await post({ jsonrpc: "2.0", id: 1, method: "ping" }, { ASSETS: fakeAssets, API_TOKEN: "secret" });
check("token required -> 401 without header", res.status === 401);
res = await post({ jsonrpc: "2.0", id: 1, method: "ping" },
  { ASSETS: fakeAssets, API_TOKEN: "secret" }, { authorization: "Bearer secret" });
j = await res.json();
check("correct token -> 200", res.status === 200 && j.result);

// get_skill with no assets binding -> clean message, not a crash
res = await post({ jsonrpc: "2.0", id: 3, method: "tools/call",
  params: { name: "get_skill", arguments: { name: "abusing-dpapi-for-credential-access" } } }, {});
j = await res.json();
check("get_skill without assets is a clean error", j.result?.isError === true);

// MCP 2026-07-28: no handshake, details travel with each request
const META = "io.modelcontextprotocol/";
const modern = (method, params = {}, { headers = {}, version = "2026-07-28", path = "/mcp" } = {}) =>
  worker.fetch(
    new Request(`https://x${path}`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "mcp-protocol-version": version,
        "mcp-method": method,
        ...(params.name && { "mcp-name": params.name }),
        ...(method === "resources/read" && { "mcp-name": params.uri }),
        ...headers,
      },
      body: JSON.stringify({
        jsonrpc: "2.0", id: 1, method,
        params: { ...params, _meta: { [`${META}protocolVersion`]: version, [`${META}clientCapabilities`]: {} } },
      }),
    }),
    { ASSETS: fakeAssets }
  );
for (const [path, name] of [["/mcp", "security-skills"], ["/defense/mcp", "security-guides-defense"]]) {
  res = await modern("server/discover", {}, { path });
  j = await res.json();
  check(`new MCP: ${path} discover`, res.status === 200 && j.result.resultType === "complete" &&
    j.result.supportedVersions[0] === "2026-07-28" && j.result.cacheScope === "public" &&
    j.result._meta[`${META}serverInfo`].name === name);
  check(`new MCP: ${path} says what it offers`,
    ["tools", "resources", "prompts"].every((k) => j.result.capabilities[k]) &&
    isDeepStrictEqual(j.result.capabilities.extensions, { "io.modelcontextprotocol/skills": {} }));
}
j = await (await modern("tools/list")).json();
check("new MCP: tools/list", isDeepStrictEqual(j.result.tools, TOOLS) && TOOLS.length === 6 && j.result.resultType === "complete" && j.result.ttlMs > 0);
j = await (await modern("tools/call", { name: "search_skills", arguments: { query: "phishing" } })).json();
check("new MCP: tools/call", j.result.resultType === "complete" && j.result.content[0].text.includes("matching") && !("ttlMs" in j.result));
res = await modern("tools/call", { name: "list_subdomains" }, { headers: { "mcp-name": `=?base64?${btoa("list_subdomains")}?=` } });
check("new MCP: encoded Mcp-Name works", res.status === 200);
res = await modern("tools/call", { name: "list_subdomains" }, { headers: { "mcp-name": "get_skill" } });
check("new MCP: mismatched header is refused", res.status === 400 && (await res.json()).error.code === -32020);
res = await modern("tools/list", {}, { version: "1900-01-01" });
j = await res.json();
check("new MCP: unknown version is refused", res.status === 400 && j.error.code === -32022 && j.error.data.supported.includes("2026-07-28"));
for (const method of ["ping", "resources/subscribe", "resources/directory/read", "toString", "constructor"]) {
  res = await modern(method);
  check(`new MCP: ${method} is 404`, res.status === 404 && (await res.json()).error.code === -32601);
}
res = await post({ jsonrpc: "2.0", id: 1, method: "tools/list" }, undefined, { "mcp-protocol-version": "2026-07-28" });
check("new MCP: missing details are refused", res.status === 400 && (await res.json()).error.code === -32020);
for (const version of ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]) {
  res = await post({ jsonrpc: "2.0", id: 1, method: "ping" }, undefined, { "mcp-protocol-version": version });
  j = await res.json();
  check(`old MCP: ${version} replies are unchanged`, res.status === 200 && JSON.stringify(j.result) === "{}");
}
res = await post({ jsonrpc: "2.0", id: 1, method: "tools/list" }, undefined, { "mcp-protocol-version": "2099-01-01" });
j = await res.json();
check("a version that doesn't exist is refused", res.status === 400 && j.error.code === -32022 && j.error.data.requested === "2099-01-01");
for (const method of ["tools/list", "prompts/list", "resources/list", "resources/templates/list", "skills/list"]) {
  j = (await (await modern(method)).json()).result;
  check(`new MCP: ${method} says how long to keep it`, j.resultType === "complete" && j.ttlMs > 0 && j.cacheScope === "public" && !("nextCursor" in j));
  res = await modern(method, { cursor: "abc" });
  check(`new MCP: ${method} refuses a made-up cursor`, res.status === 200 && (await res.json()).error.code === -32602);
}

// Resources and skills: every guide by its address
const addressOf = (name) => `skill://${name}/SKILL.md`;
const uri = addressOf("analyzing-kubernetes-audit-logs");
const LIMIT = { skills: 100, list: 512 * 1024, header: 32 * 1024, file: 1024 * 1024 }; // what Claude accepts from one server
for (const [path, offered, hidden] of [["/mcp", all, []], ["/defense/mcp", approved, left]]) {
  const ask = async (method, params) => (await modern(method, params, { path })).json();
  const { skills } = (await ask("skills/list")).result;
  check(`${path}: the skill list is short enough for Claude`,
    skills.length >= 10 && skills.length <= LIMIT.skills && Buffer.byteLength(JSON.stringify(skills)) <= LIMIT.list);
  const { resources } = (await ask("resources/list")).result;
  check(`${path}: resources and skills list the same guides`, isDeepStrictEqual(resources.map((r) => r.uri), skills.map((s) => s.uri)));
  check(`${path}: every listed guide is in this library`, resources.every((r) => offered.includes(r.name) && r.uri === addressOf(r.name) && r.description && r.mimeType === "text/markdown"));
  check(`${path}: a listed skill is the same as when asked for by address`,
    (await Promise.all(skills.map(async (s) => isDeepStrictEqual((await ask("skills/get", { uri: s.uri })).result.skill, s)))).every(Boolean));

  const bad = (await Promise.all(offered.map(async (name) => {
    const [got, read] = await Promise.all([ask("skills/get", { uri: addressOf(name) }), ask("resources/read", { uri: addressOf(name) })]);
    const { skill } = got.result;
    const [file, ...more] = read.result.contents;
    const bytes = Buffer.from(file.text, "utf8");
    const header = /^---\r?\n([^]*?)\r?\n---\r?\n/.exec(file.text)[1];
    const ok =
      !more.length && file.uri === addressOf(name) && file.mimeType === "text/markdown" && skill.uri === file.uri && skill.frontmatter.name === name &&
      isDeepStrictEqual(skill.frontmatter, parse(header)) && header.length <= LIMIT.header && bytes.length <= LIMIT.file &&
      isDeepStrictEqual(skill.resources, [{ uri: file.uri, digest: `sha256:${createHash("sha256").update(bytes).digest("hex")}`, size: bytes.length }]);
    return ok ? null : name;
  }))).filter(Boolean);
  check(`${path}: every guide opens by address and matches its header, size and SHA-256`, bad.length === 0, bad.slice(0, 5).join(", "));

  const refusedByAddress = async (address) => {
    const replies = await Promise.all(["skills/get", "resources/read"].map((method) => ask(method, { uri: address })));
    return replies.every((r) => r.error?.code === -32602 && !r.result);
  };
  if (hidden.length) {
    check(`${path}: every left-out guide is refused by address`, (await Promise.all(hidden.map((n) => refusedByAddress(addressOf(n))))).every(Boolean));
  }
  const wrong = ["skill://nope/SKILL.md", "skill://../../LICENSE.txt", `${uri}?x`, `${uri}/`, uri.toUpperCase(), uri.replace("SKILL.md", "references/api.md"),
    "skill://__proto__/SKILL.md", "file:///etc/passwd", "https://risks.dev/skills/x/SKILL.md"];
  check(`${path}: addresses that don't exist are refused`, (await Promise.all(wrong.map(refusedByAddress))).every(Boolean));
}
j = await (await post({ jsonrpc: "2.0", id: 1, method: "resources/read", params: { uri } })).json();
check("old MCP: a guide opens by address", j.result.contents[0].text.includes("Kubernetes") && !("ttlMs" in j.result));
for (const params of [undefined, {}, { uri: 5 }, { uri: [uri] }, { uri: null }, { uri: `${uri}\n` }]) {
  j = await (await post({ jsonrpc: "2.0", id: 1, method: "resources/read", params })).json();
  check(`an address of ${JSON.stringify(params?.uri)} is refused`, j.error?.code === -32602);
}
j = (await (await modern("resources/read", { uri: "skill://nope/SKILL.md" })).json()).error;
check("an unknown address says which one", j.data.uri === "skill://nope/SKILL.md" && j.message.includes("search_skills"));
res = await modern("resources/read", { uri }, { headers: { "mcp-name": "skill://nope/SKILL.md" } });
check("new MCP: resources/read checks its header", res.status === 400 && (await res.json()).error.code === -32020);
j = await (await post({ jsonrpc: "2.0", id: 1, method: "resources/read", params: { uri } }, {})).json();
check("a guide that doesn't load is a server error, not an empty one", j.error?.code === -32603);
j = (await (await modern("resources/templates/list", {}, { path: "/defense/mcp" })).json()).result.resourceTemplates;
check("the address pattern works for a real guide", j.length === 1 && j[0].uriTemplate.replace("{name}", "analyzing-kubernetes-audit-logs") === uri && j[0].description.includes(`${approved.length}`));

// Ready-made prompts
const { prompts } = (await (await modern("prompts/list")).json()).result;
check("6 prompts, each explained", prompts.length === 6 && prompts.every((p) => p.title && p.description && p.arguments.every((a) => a.description && a.required)));
const promptText = async (name, args, path) => (await (await modern("prompts/get", { name, arguments: args }, { path })).json());
const toolNames = TOOLS.map((t) => t.name);
for (const p of prompts) {
  const args = Object.fromEntries(p.arguments.map((a) => [a.name, "AWS CloudTrail"]));
  for (const path of ["/mcp", "/defense/mcp"]) {
    const { messages } = (await promptText(p.name, args, path)).result;
    const text = messages[0].content.text;
    check(`${path} prompt ${p.name} only names real tools and defensive guides`,
      messages.length === 1 && messages[0].role === "user" && !/undefined|https?:/.test(text) && (!p.arguments.length || text.includes("AWS CloudTrail")) &&
      [...text.matchAll(/"([a-z0-9]+(?:-[a-z0-9]+)+)"/g)].every(([, n]) => approved.includes(n)) &&
      [...text.matchAll(/\b[a-z]+_[a-z]+\b/g)].every(([n]) => toolNames.includes(n)));
  }
}
const withInput = prompts.find((p) => p.arguments.length);
const input = withInput.arguments[0].name;
for (const [label, name, args] of [
  ["an unknown prompt", "nope", {}], ["a built-in name", "constructor", {}], ["no input", withInput.name, {}], ["blank input", withInput.name, { [input]: " \n " }],
  ["input that isn't text", withInput.name, { [input]: 5 }], ["input that's too long", withInput.name, { [input]: "x".repeat(101) }],
]) check(`prompts refuse ${label}`, (await promptText(name, args)).error?.code === -32602);
const flattened = (await promptText(withInput.name, { [input]: "Windows\n\n1. Security\u202e\u200b events" })).result.messages[0].content.text;
check("prompt input stays on one line", flattened.includes("Windows 1. Security events"));

// A2A
const a2a = async (method, params, headers = {}) =>
  (await worker.fetch(
    new Request("https://x/a2a", { method: "POST", headers, body: JSON.stringify({ jsonrpc: "2.0", id: 7, method, params }) }),
    { ASSETS: fakeAssets }
  )).json();
const say = (text) => a2a("SendMessage", { message: { messageId: "1", role: "ROLE_USER", parts: [{ text }] } });
j = await say("triage a phishing email");
check("A2A finds guides", j.id === 7 && j.result.message.role === "ROLE_AGENT" && j.result.message.parts[0].text.includes("phishing"));
const firstName = /\*\*(.+?)\*\*/.exec(j.result.message.parts[0].text)[1];
check("A2A returns a guide by name", (await say(firstName)).result.message.parts[0].text.startsWith("---"));
check("A2A refuses empty text", (await say("  ")).error.code === -32602);
check("A2A refuses a null message", (await a2a("SendMessage", null)).error.code === -32602);
check("A2A has no tasks", (await a2a("GetTask", { id: "x" })).error.code === -32001);
check("A2A refuses other versions", (await a2a("SendMessage", {}, { "a2a-version": "0.3" })).error.code === -32009);

// Discovery files: present when true, absent for the sign-in this server doesn't have
for (const path of ["/.well-known/mcp/server-card.json", "/.well-known/agent-card.json", "/.well-known/poppy.json"]) {
  res = await get(path);
  check(`${path} is JSON`, res.status === 200 && typeof (await res.json()) === "object");
}
for (const path of ["/.well-known/oauth-protected-resource", "/.well-known/oauth-authorization-server"]) {
  check(`${path} is absent`, (await get(path)).status === 404);
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

// HTTP-level test of the real Worker fetch handler, in-process (no deploy).
// Uses node's global Request/Response. A fake ASSETS binding reads skill
// text from public/skills so get_skill can be exercised too.
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import worker from "../src/index.js";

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
check("health 200 + skill count", res.status === 200 && j.skills === 818, `status ${res.status}`);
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
check("skills index lists every guide", j.skills.length === 818 && j.$schema.endsWith("/0.2.0/schema.json"));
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
const approved = JSON.parse(await readFile(join(here, "../src/defense-guides.json"), "utf8"));
const all = JSON.parse(await readFile(join(here, "../src/skills-index.json"), "utf8")).skills.map((s) => s.name);
check("defense list has only real, unique guides",
  new Set(approved).size === approved.length && approved.every((n) => all.includes(n)) && approved.length < all.length);
check("defense server has its own name", (await defense("initialize", {})).serverInfo.name === "security-guides-defense");
check("defense reads an approved guide",
  (await defenseTool("get_skill", { name: "analyzing-kubernetes-audit-logs" })).content[0].text.includes("Kubernetes"));
const left = all.filter((n) => !approved.includes(n));
const blocked = await Promise.all(left.map((name) => defenseTool("get_skill", { name })));
check("defense refuses every left-out guide", blocked.every((r) => r.isError && r.content[0].text.startsWith("No skill named")));
const found = await Promise.all(left.map((name) => defenseTool("search_skills", { query: name.replaceAll("-", " "), limit: 25 })));
const listed = found.flatMap((r) => [...r.content[0].text.matchAll(/^- (\S+) \[/gm)].map((m) => m[1]));
check("defense search never lists a left-out guide", listed.length > 0 && listed.every((n) => approved.includes(n)));
const counts = (await defenseTool("list_subdomains", {})).content[0].text;
check("defense subject counts match", [...counts.matchAll(/\((\d+)\)/g)].reduce((t, m) => t + +m[1], 0) === approved.length);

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
}
j = await (await modern("tools/list")).json();
check("new MCP: tools/list", j.result.tools.length === 3 && j.result.resultType === "complete" && j.result.ttlMs > 0);
j = await (await modern("tools/call", { name: "search_skills", arguments: { query: "phishing" } })).json();
check("new MCP: tools/call", j.result.resultType === "complete" && j.result.content[0].text.includes("matching") && !("ttlMs" in j.result));
res = await modern("tools/call", { name: "list_subdomains" }, { headers: { "mcp-name": `=?base64?${btoa("list_subdomains")}?=` } });
check("new MCP: encoded Mcp-Name works", res.status === 200);
res = await modern("tools/call", { name: "list_subdomains" }, { headers: { "mcp-name": "get_skill" } });
check("new MCP: mismatched header is refused", res.status === 400 && (await res.json()).error.code === -32020);
res = await modern("tools/list", {}, { version: "1900-01-01" });
j = await res.json();
check("new MCP: unknown version is refused", res.status === 400 && j.error.code === -32022 && j.error.data.supported.includes("2026-07-28"));
for (const method of ["ping", "resources/list"]) {
  res = await modern(method);
  check(`new MCP: ${method} is 404`, res.status === 404 && (await res.json()).error.code === -32601);
}
res = await post({ jsonrpc: "2.0", id: 1, method: "tools/list" }, undefined, { "mcp-protocol-version": "2026-07-28" });
check("new MCP: missing details are refused", res.status === 400 && (await res.json()).error.code === -32020);
res = await post({ jsonrpc: "2.0", id: 1, method: "ping" }, undefined, { "mcp-protocol-version": "2025-06-18" });
j = await res.json();
check("old MCP: replies are unchanged", res.status === 200 && JSON.stringify(j.result) === "{}");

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

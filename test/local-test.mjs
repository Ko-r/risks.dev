// Local test: drives the MCP core the same way a client would, reading skill
// text from public/skills (what the Worker serves). No network, no deploy.
//
// Usage: node test/local-test.mjs [/path/to/library]
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { handleMessage } from "../src/mcp.js";

const here = dirname(fileURLToPath(import.meta.url));
const lib = process.argv[2] || join(here, "..", "public");
const index = JSON.parse(await readFile(join(here, "..", "src", "skills-index.json"), "utf8"));

const store = async (name) => {
  try {
    return await readFile(join(lib, "skills", name, "SKILL.md"), "utf8");
  } catch {
    return null;
  }
};
const ctx = { index, store };

let pass = 0, fail = 0;
function check(label, cond, detail = "") {
  if (cond) { pass++; console.log(`  ok   ${label}`); }
  else { fail++; console.log(`  FAIL ${label} ${detail}`); }
}
const call = (msg) => handleMessage(msg, ctx);

console.log(`index: ${index.total} skills\n`);

// initialize
let r = await call({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
check("initialize returns serverInfo", r?.result?.serverInfo?.name === "security-skills");

// initialized notification -> no reply
r = await call({ jsonrpc: "2.0", method: "notifications/initialized" });
check("initialized notification has no reply", r === null);

// tools/list
r = await call({ jsonrpc: "2.0", id: 2, method: "tools/list" });
const toolNames = (r?.result?.tools || []).map((t) => t.name);
check("tools/list has the 3 tools",
  ["search_skills", "get_skill", "list_subdomains"].every((n) => toolNames.includes(n)),
  JSON.stringify(toolNames));

// list_subdomains
r = await call({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "list_subdomains", arguments: {} } });
check("list_subdomains returns text", r?.result?.content?.[0]?.text?.includes("cloud-security"));

// search: routing returns a short list, not everything
async function search(query, args = {}) {
  const res = await call({ jsonrpc: "2.0", id: 9, method: "tools/call",
    params: { name: "search_skills", arguments: { query, ...args } } });
  return res.result.content[0].text;
}
let t = await search("decrypt windows dpapi credentials");
check("search finds the DPAPI skill", t.includes("abusing-dpapi-for-credential-access"), t.slice(0, 120));
const lines = t.split("\n").filter((l) => l.startsWith("- "));
check("search returns a short list (<=8)", lines.length >= 1 && lines.length <= 8, `got ${lines.length}`);

t = await search("T1555");
check("search works by MITRE id", t.toLowerCase().includes("credential") || t.includes("dpapi"), t.slice(0, 120));

t = await search("review IAM policy", { subdomain: "cloud-security", limit: 5 });
check("search honors subdomain filter", !t.startsWith("No matching"), t.slice(0, 80));

t = await search("zzzqqq vbnmlk qwerasdf zxcvbhjk");
check("search handles no matches", t.startsWith("No matching"), t.slice(0, 60));

// search: the result cap always applies, even when the query has no usable words
const count = (text) => text.split("\n").filter((l) => l.startsWith("- ")).length;
check("limit is capped at 25", count(await search("windows", { limit: 9999 })) === 25);
check("limit is capped with only stop words", count(await search("security", { limit: 9999 })) === 25);
check("a negative limit returns 1", count(await search("security", { limit: -5 })) === 1);
check("an invalid limit uses the default", count(await search("security", { limit: "abc" })) === 8);

// index quality: every skill has a full, single-line description
const bad = index.skills.filter((s) => s.description.length < 40 || s.description.includes("\n"));
check("every skill has a description", bad.length === 0, bad.slice(0, 3).map((s) => s.name).join(", "));

// directory requirements: title and read-only labels on each tool
r = await call({ jsonrpc: "2.0", id: 19, method: "tools/list" });
check("tools have titles and read-only labels",
  r.result.tools.every((x) => x.title && x.annotations?.title && x.annotations.readOnlyHint === true));

// get_skill: full text from the store
r = await call({ jsonrpc: "2.0", id: 20, method: "tools/call",
  params: { name: "get_skill", arguments: { name: "abusing-dpapi-for-credential-access" } } });
const full = r.result.content?.[0]?.text || "";
check("get_skill returns full SKILL.md", full.includes("Abusing DPAPI") && full.length > 1000, `len ${full.length}`);

// get_skill: unknown name is a clean error
r = await call({ jsonrpc: "2.0", id: 21, method: "tools/call",
  params: { name: "get_skill", arguments: { name: "no-such-skill" } } });
check("get_skill rejects unknown name", r.result?.isError === true);

// unknown method
r = await call({ jsonrpc: "2.0", id: 22, method: "nope/nope" });
check("unknown method returns -32601", r?.error?.code === -32601);

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

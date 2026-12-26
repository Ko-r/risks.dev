// Runs public/webmcp.js against fake browsers, with the real MCP code behind it.
import { readFile } from "node:fs/promises";
import { handleMessage } from "../src/mcp.js";
import { TOOLS } from "../src/tools.js";

const root = new URL("../", import.meta.url);
const index = JSON.parse(await readFile(new URL("src/skills-index.json", root), "utf8"));
const script = await readFile(new URL("public/webmcp.js", root), "utf8");
const store = (name) => readFile(new URL(`public/skills/${name}/SKILL.md`, root), "utf8");

let pass = 0, fail = 0;
const check = (name, ok) => { ok ? pass++ : fail++; console.log(`${ok ? "PASS" : "FAIL"}  ${name}`); };

async function load({ window = {}, document = {}, navigator = {} }) {
  let requests = 0;
  const fetch = async (url, { body }) => {
    requests++;
    return new Response(JSON.stringify(await handleMessage(JSON.parse(body), { index, store })));
  };
  await new Function("window", "document", "navigator", "fetch", `return ${script.slice(script.indexOf("(async"))}`)(window, document, navigator, fetch);
  return requests;
}
const recorder = (tools) => ({ registerTool: async (t) => { tools.push(t); } });

check("browsers without WebMCP make no requests", (await load({})) === 0);
for (const [label, env, describe] of [
  ["window.toolManager", (m) => ({ window: { toolManager: m } }), (t) => t.naturalLanguageProperties],
  ["document.modelContext", (m) => ({ document: { modelContext: m } }), (t) => t],
  ["navigator.modelContext", (m) => ({ navigator: { modelContext: m } }), (t) => t],
]) {
  const tools = [];
  await load(env(recorder(tools)));
  check(`${label}: registers every tool`, tools.length === 6 && tools.map((t) => t.name).join() === TOOLS.map((t) => t.name).join());
  check(`${label}: every tool is described and read-only`, tools.length && tools.every((t) => describe(t).description && describe(t).inputSchema && t.annotations.readOnlyHint));
  const found = await tools[0].execute({ query: "kubernetes audit logs" });
  const guide = await tools[1].execute({ name: "analyzing-kubernetes-audit-logs" });
  check(`${label}: search and read work`, found.content[0].text.includes("analyzing-kubernetes-audit-logs") && guide.content[0].text.length > 500 && !guide.isError);
}

const layout = ["index", "wiki", "defense", "privacy", "support", "404"];
const html = await Promise.all(layout.map((p) => readFile(new URL(`public/${p}.html`, root), "utf8")));
check("main pages load the script", html.every((h) => h.includes('src="/webmcp.js"')));

console.log(`\n${pass} passed, ${fail} failed`);
process.exitCode = fail ? 1 : 0;

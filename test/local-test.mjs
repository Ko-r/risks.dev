// Local test: drives the MCP core the same way a client would, reading skill
// text from public/skills (what the Worker serves). No network, no deploy.
//
// Usage: node test/local-test.mjs [/path/to/library]
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { defenseIndex } from "../src/defense.js";
import { FULL_NOTE, handleMessage, instructionsFor, SERVER_INFO } from "../src/mcp.js";
import { EVERYDAY_WORDS } from "../src/everyday-words.js";
import { searchSkills } from "../src/router.js";
import { stemsOf, wordsOf } from "../src/words.js";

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
const ctx = { index, store, info: SERVER_INFO, instructions: instructionsFor(index.total, FULL_NOTE) };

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
const project = (file) => readFile(join(here, "..", file), "utf8");
const versions = await Promise.all(["package.json", "package-lock.json", "server.json"].map(async (f) => JSON.parse(await project(f)).version));
check("every file has the same version, and the changelog describes it",
  versions.every((v) => v === SERVER_INFO.version) && (await project("CHANGELOG.md")).includes(`\n## ${SERVER_INFO.version} (`), versions.join());
check("initialize offers tools, resources and prompts",
  ["tools", "resources", "prompts"].every((k) => r.result.capabilities[k]) && !r.result.capabilities.extensions);
check("instructions fit in 4,096 characters and credit the source",
  r.result.instructions.length < 4096 && r.result.instructions.includes("mukul975") && r.result.instructions.includes("isn't affiliated with Anthropic"),
  `${r.result.instructions.length}`);

// initialized notification -> no reply
r = await call({ jsonrpc: "2.0", method: "notifications/initialized" });
check("initialized notification has no reply", r === null);

// tools/list
r = await call({ jsonrpc: "2.0", id: 2, method: "tools/list" });
const toolNames = (r?.result?.tools || []).map((t) => t.name);
check("tools/list has the 6 tools",
  toolNames.join() === "search_skills,get_skill,list_subdomains,list_tags,list_techniques,related_skills",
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
const namesIn = (text) => [...text.matchAll(/^- (\S+) \[/gm)].map((m) => m[1]);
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

t = await search("Which guides cover MITRE technique T1555?", { limit: 5 });
const byId = new Set(index.skills.filter((s) => JSON.stringify(s).includes("T1555")).map((s) => s.name));
check("an ID in a question puts every guide with that ID first",
  byId.size > 0 && byId.size < 5 && namesIn(t).slice(0, byId.size).every((n) => byId.has(n)), t.slice(0, 200));
check("a full stop after a word doesn't hide it", namesIn(await search("harden containers."))[0] === namesIn(await search("harden containers"))[0]);
check("search understands a plain question", namesIn(await search("How should we respond to a ransomware incident?"))[0] === "performing-ransomware-response");

// search: the fewer guides use a word, the more it counts
const first = (query, library = index) => searchSkills(library, query, { limit: 1 })[0]?.name;
const made = (name, description, tags, more = {}) => ({ name, description, subdomain: "soc-operations", tags, ...more });
const small = { skills: [
  ...["badge", "cloud", "disk", "door", "phone", "printer", "robot", "web", "wifi"].map((w) => made(`${w}-investigation`, `Steps for a ${w} investigation.`, [w], { mitre_attack: ["T1078"] })),
  made("reading-mailbox-logs", "What MailItemsAccessed means for a mailbox.", ["mailbox", "mailitemsaccessed"]),
] };
check("a rare word beats a common one", first("MailItemsAccessed investigation", small) === "reading-mailbox-logs", first("MailItemsAccessed investigation", small));
check("a word no guide uses doesn't get in the way", first("zzzqqq MailItemsAccessed investigation", small) === "reading-mailbox-logs", first("zzzqqq MailItemsAccessed investigation", small));
check("an ID counts in full, however common it is", first("T1078 mailbox", small)?.endsWith("-investigation"), first("T1078 mailbox", small));
check("a rare word finds its guide in the real library", first("MailItemsAccessed investigation") === "investigating-compromised-microsoft-365-mailboxes-with-kql", first("MailItemsAccessed investigation"));

// search: people's own words, other forms of a word, typing mistakes
const own = {
  "my email got hacked": "detecting-email-account-compromise",
  "We had a data breach, what now?": "containing-active-breach",
  "cloud security checklist": "auditing-cloud-with-cis-benchmarks",
  "k8s audit logs": "analyzing-kubernetes-audit-logs",
  "kuberne audit logs": "analyzing-kubernetes-audit-logs",
  "analyse malware behaviour in a sandbox": "analyzing-malware-behavior-with-cuckoo-sandbox",
  "set up a vpn": "deploying-tailscale-for-zero-trust-vpn",
};
const missed = Object.keys(own).filter((q) => first(q) !== own[q]);
check("search understands everyday words", !missed.length, missed.map((q) => `${q}: ${first(q)}`).join("; "));
const same = (a, b) => namesOf(a).join() === namesOf(b).join();
const namesOf = (query, library = index) => searchSkills(library, query, { limit: 8 }).map((s) => s.name);
check("other forms of a word find the same", same("encrypting backups", "encrypted backup") && same("vulnerabilities in containers", "container vulnerability"));
check("one typing mistake doesn't matter", first("ransomeware response") === "performing-ransomware-response" && first("kubernetse audit logs") === "analyzing-kubernetes-audit-logs", `${first("ransomeware response")}, ${first("kubernetse audit logs")}`);
const kev = "performing-cve-prioritization-with-kev-catalog";
check("a guide with the whole search word for word comes first", [index, defenseIndex].every((library) => ["known exploited vulnerabilities", "What are known exploited vulnerab"].every((q) => first(q, library) === kev)), first("known exploited vulnerabilities"));
const terms = { skills: [made("api-notes", "An API, and security for it.", ["api"]), made("web-checks", "API security in short.", ["api"])] };
check("\"security\" is part of a term", first("API security", terms) === "web-checks" && first("API", terms) === "api-notes", first("API security", terms));
check("filler words around a search change nothing", same("How do I analyze a memory dump?", "analyze a memory dump") && same("is there a way to find rootkits", "way rootkits"));
const words = { skills: [made("init-scripts", "Look at init and lookout.", ["init"]), made("limiting-privileges", "Only what's needed.", ["privilege"]), made("reading-logs", "Read logs.", ["logs"])] };
check("small words aren't joined, and \"right\" doesn't mean \"rights\"", namesOf("what is in it, logs", words).join() === "reading-logs" && !namesOf("right now", words).length && namesOf("rights", words).join() === "limiting-privileges", `${namesOf("what is in it, logs", words)}; ${namesOf("right now", words)}`);
const byParent = { skills: [made("a-part", "One part.", [], { mitre_attack: ["T1555.003"] }), made("b-whole", "All of it.", [], { mitre_attack: ["T1555"] }), made("c-other", "Something else.", [], { mitre_attack: ["T1003"] })] };
check("a technique also finds guides about its parts, after its own", namesOf("T1555", byParent).join() === "b-whole,a-part" && namesOf("T1555.003", byParent).join() === "a-part", namesOf("T1555", byParent).join());

// The list of everyday words: every row can be read, and every guide word is in a guide.
const guideWords = index.skills.map((s) => new Set([s.name, s.description, s.subdomain, ...s.tags].flatMap((text) => stemsOf(wordsOf(text)))));
const badRows = EVERYDAY_WORDS.split("\n").filter((row) => row && !row.startsWith("#")).filter((row) => {
  if (/^[a-z0-9]+ = [a-z0-9]+(, [a-z0-9]+)*$/.test(row)) return false;
  if (!/^[a-z0-9]+( [a-z0-9]+)*(, [a-z0-9]+( [a-z0-9]+)*)*: [a-z0-9]+( [a-z0-9]+)*(, [a-z0-9]+( [a-z0-9]+)*)*$/.test(row)) return true;
  const [guide, everyday] = row.split(": ").map((list) => list.split(", "));
  const known = (term) => ((stems) => stems.length && guideWords.some((guideHas) => stems.every((s) => guideHas.has(s))))(stemsOf(wordsOf(term)));
  return !guide.every(known) || everyday.some((word) => guide.includes(word)) || new Set(everyday).size < everyday.length;
});
check("the list of everyday words is in order", !badRows.length, badRows.join(" | "));

// search: a guide's own name finds that guide
const nested = { skills: [made("a-disk-forensics-plan", "Disk forensics, step by step.", ["disk", "forensics"]), made("disk-forensics", "Look at it.", [])] };
const typed = ["disk-forensics", "Disk Forensics", "disk forensics."].filter((q) => first(q, nested) !== "disk-forensics");
check("a name can be typed with hyphens, spaces or a full stop", !typed.length, typed.join(", "));
const lost = index.skills.filter(({ name }) => first(name.replaceAll("-", " ")) !== name).map((s) => s.name);
check("every guide comes first for its own name", !lost.length, lost.join(", "));

// search: the example questions on the /defense page find these guides
const examples = {
  "Find a guide for investigating suspicious Kubernetes audit logs.": "analyzing-kubernetes-audit-logs",
  "How should I prepare for a CMMC Level 2 assessment?": "achieving-cmmc-level-2-compliance",
  "Find a guide for hardening our Docker containers.": "hardening-docker-containers-for-production",
  "Walk me through responding to a ransomware incident.": "performing-ransomware-response",
};
const defensePage = await project("public/defense.html");
const wrong = Object.keys(examples).filter((q) => !defensePage.includes(q) || first(q, defenseIndex) !== examples[q]);
check("the example questions on /defense find the right guides", !wrong.length, wrong.join(" "));

// input that can't work gets a message that says what to change
const tool = async (name, args) => (await call({ jsonrpc: "2.0", id: 9, method: "tools/call", params: { name, arguments: args } })).result;
const refused = async (label, name, args, says) => {
  const res = await tool(name, args);
  check(label, res?.isError === true && res.content[0].text.includes(says), JSON.stringify(res)?.slice(0, 160));
};
for (const limit of [0, -5, 26, 1000, 2.5, "abc", true, [3]]) await refused(`limit ${JSON.stringify(limit)} is refused`, "search_skills", { query: "windows", limit }, "from 1 to 25");
check("limit 25 works", namesIn(await search("windows", { limit: 25 })).length === 25);
check("no limit gives 8", namesIn(await search("windows")).length === 8);
await refused("an unknown subject is refused", "search_skills", { query: "windows", subdomain: "nope" }, "list_subdomains");
await refused("only general words are refused", "search_skills", { query: "find a security skill" }, "general words");
await refused("words it can't read are refused", "search_skills", { query: "日本語" }, "in English");
t = await search("security", { subdomain: "cloud-security", limit: 25 });
check("general words with a subject list that subject", namesIn(t).length === 25 && /^25 of \d+ guides in cloud-security/.test(t), t.slice(0, 80));

// list_tags
t = (await tool("list_tags", {})).content[0].text;
const counted = (text) => [...text.matchAll(/^(.+) \((\d+)\)$/gm)].map((m) => [m[1], +m[2]]);
check("list_tags lists 50 and says there are more", counted(t).length === 50 && /^Showing 50 of [\d,]+ tags/.test(t), t.slice(0, 80));
check("list_tags starts with the most used", counted(t).every(([, n], i, all) => !i || n <= all[i - 1][1]));
check("list_tags counts are right", counted(t).every(([tag, n]) => index.skills.filter((s) => s.tags.some((x) => x.toLowerCase() === tag)).length === n));
t = (await tool("list_tags", { query: "Incident Response" })).content[0].text;
check("list_tags filters, with or without hyphens", counted(t).some(([tag]) => tag === "incident-response") && counted(t).every(([tag]) => tag.includes("incident")), t.slice(0, 120));
check("list_tags says when nothing matches", (await tool("list_tags", { query: "zzzz" })).content[0].text.startsWith("No tags match"));
await refused("list_tags checks its limit", "list_tags", { limit: 201 }, "from 1 to 200");

// list_techniques
t = (await tool("list_techniques", { query: "t1555" })).content[0].text;
check("list_techniques finds an ID and its parts", counted(t).some(([id]) => id === "T1555") && counted(t).every(([id]) => id.startsWith("T1555")), t.slice(0, 120));
for (const [framework, sample] of [["mitre-attack", /^T\d{4}/], ["mitre-atlas", /^AML\.T/], ["nist-csf", /^[A-Z]{2}\.[A-Z]{2}-\d/], ["nist-ai-rmf", /^(GOVERN|MAP|MEASURE|MANAGE)-/]]) {
  const found = counted((await tool("list_techniques", { framework, limit: 200 })).content[0].text);
  check(`list_techniques lists ${framework} IDs`, found.length > 5 && found.every(([id]) => sample.test(id)), JSON.stringify(found.find(([id]) => !sample.test(id))));
}
await refused("an unknown framework is refused", "list_techniques", { framework: "iso" }, "mitre-attack");

// related_skills
t = (await tool("related_skills", { name: "analyzing-kubernetes-audit-logs" })).content[0].text;
check("related_skills finds similar guides", namesIn(t).length === 5 && !namesIn(t).includes("analyzing-kubernetes-audit-logs") && namesIn(t).filter((n) => /kubernetes/.test(n)).length >= 2, t.slice(0, 200));
check("related_skills keeps to its limit", namesIn((await tool("related_skills", { name: "analyzing-kubernetes-audit-logs", limit: 2 })).content[0].text).length === 2);
await refused("related_skills needs a real guide", "related_skills", { name: "nope" }, "search_skills");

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

// a tool that doesn't exist is a protocol error, not a tool result
r = await call({ jsonrpc: "2.0", id: 21, method: "tools/call", params: { name: "no_such_tool", arguments: {} } });
check("unknown tool returns -32602", r?.error?.code === -32602 && r.error.message.includes("no_such_tool"));
r = await call({ jsonrpc: "2.0", id: 21, method: "tools/call", params: { name: "search_skills", arguments: ["x"] } });
check("arguments must be an object", r?.error?.code === -32602);
r = await handleMessage({ jsonrpc: "2.0", id: 21, method: "tools/call", params: { name: "get_skill", arguments: { name: index.skills[0].name } } },
  { ...ctx, store: async () => { throw new Error("secret detail"); } });
check("a server problem doesn't leak its details", r.result.isError === true && !JSON.stringify(r).includes("secret"));

// unknown method
r = await call({ jsonrpc: "2.0", id: 22, method: "nope/nope" });
check("unknown method returns -32601", r?.error?.code === -32601);

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

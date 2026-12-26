// Looks for guides we could add, tests each one and writes a report.
//
//   npm run grow
//
// Report only: it never adds a guide, commits, deploys, or runs anything from
// another project. What it finds is data, never instructions. The guides it
// suggests go in dashboard/output/candidates/ (not in Git) for a person to read.
// How to add one: docs/growing.md
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { mkdir, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { parse } from "yaml";
import { guideProblems, guideWarnings, splitGuide } from "../scripts/check-guide.mjs";
import { tidyGuide } from "../scripts/tidy-headers.mjs";
import { SOURCE } from "../src/mcp.js";
import { tokenize } from "../src/router.js";
import { backtest, firstPlaces } from "./backtest.mjs";
import { loadSplunk, toGuide } from "./splunk.mjs";

const ROOT = new URL("../", import.meta.url);
const OUT = new URL("dashboard/output/", ROOT);
// Copies of other projects stay outside this folder, so they can't end up in a commit.
const COPIES = join(homedir(), ".risks-dev", "sources");
const LIBRARY = { ...SOURCE, repo: "mukul975/Anthropic-Cybersecurity-Skills", licenseSha256: "a941b58ef0ba43a31e24ae7ece1b743a585efed9e37792b9ca063e0798be1cbe" };
const AT_ONCE = 5; // how many Splunk stories to suggest in one report
const MIN_STRONG = 3; // searches for known attacker methods a story must have

// Licenses that let us republish, as long as we give credit.
const OPEN = new Set(["Apache-2.0", "MIT", "BSD-2-Clause", "BSD-3-Clause", "CC0-1.0", "CC-BY-4.0"]);
const PROJECTS = ["topic:agent-skills cybersecurity", "topic:detection-engineering", "topic:threat-hunting", "topic:incident-response", "topic:mcp-server topic:security"];
const SERVERS = ["security", "threat", "vulnerability"];

const json = async (url) => JSON.parse(await text(url));
async function text(url) {
  const res = await fetch(url, { signal: AbortSignal.timeout(30_000) });
  if (!res.ok) throw new Error(`${new URL(url).host} returned ${res.status}`);
  return res.text();
}
const sha256 = (data) => createHash("sha256").update(data).digest("hex");
const repoOf = (source) => source.url.replace("https://github.com/", "");
const sameLicense = (source, license) => {
  if (sha256(license) !== source.licenseSha256) throw new Error("its license file changed. Read it before using anything new from there");
};

// ---------- Splunk ----------

const git = async (...args) =>
  (await promisify(execFile)("git", ["-c", "core.symlinks=false", "-c", "core.autocrlf=false", ...args], { env: { ...process.env, GIT_TERMINAL_PROMPT: "0" }, maxBuffer: 1 << 26, timeout: 600_000 })).stdout.trim();

// Downloads the newest release, or brings our copy up to it.
async function newestCopy(key, { url, folders }) {
  const tags = await git("ls-remote", "--tags", "--refs", "--sort=-v:refname", url, "v*");
  const version = /refs\/tags\/(v\d+\.\d+\.\d+)$/m.exec(tags)?.[1];
  if (!version) throw new Error("it has no release");
  const folder = join(COPIES, key);
  if (existsSync(join(folder, ".git"))) {
    await git("-C", folder, "fetch", "--depth", "1", "origin", "tag", version);
    await git("-C", folder, "checkout", "--quiet", "--force", "--detach", version);
  } else {
    await mkdir(COPIES, { recursive: true });
    await git("clone", "--quiet", "--depth", "1", "--filter=blob:none", "--sparse", "--branch", version, url, folder);
    await git("-C", folder, "sparse-checkout", "set", ...folders);
  }
  return { folder, version, commit: await git("-C", folder, "rev-parse", "HEAD") };
}

const slug = (s) => s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
const COMMON = new Set("suspicious malicious activity activities attack attacks threat threats malware campaign compromise abuse technique techniques exploitation vulnerability vulnerabilities splunk windows and".split(" "));

// True if one of our guides already mentions every word of a story's title.
export function isCovered(title, index) {
  const words = tokenize(title).filter((w) => !COMMON.has(w)).map((w) => w.replace(/s$/, ""));
  return index.skills.some((g) => { const about = `${g.name} ${g.description} ${g.tags.join(" ")}`.toLowerCase(); return words.every((w) => about.includes(w)); });
}

// Within the 64 characters a guide's name can have, without cutting a word.
export function nameFor(title) {
  const name = `detecting-${slug(title)}`;
  if (name.length > 64) return name.slice(0, 65).replace(/-[^-]*$/, "");
  return name.length > 52 ? name : `${name}-with-splunk`;
}

// The newest stories we have no guide for, each turned into a guide. A story that
// can't be turned into one is added to `odd`, so it doesn't stop the others.
export function splunkGuides(data, source, index, odd = []) {
  const done = new Set([...Object.keys(source.imported), ...(source.declined ?? [])]);
  const guides = [];
  const convert = (story) => {
    const { name, text, strong, left } = toGuide(story, data, source, {
      name: nameFor(story.name),
      title: `Detecting ${story.name} with Splunk`,
      subdomain: "threat-hunting",
      description: `Detect ${story.name} with {count} Splunk searches. Use when hunting for this activity in Splunk or building alerts for it.`,
      tags: [slug(story.name)],
    });
    if (text && strong >= MIN_STRONG) guides.push({ name, text, date: String(story.creation_date), from: `Splunk's "${story.name}" story (${story.creation_date}): ${strong} searches for known attacker methods, ${left.length} left out` });
  };
  for (const story of data.stories) {
    try {
      if (!done.has(story.name) && story.status === "production" && !isCovered(story.name, index)) convert(story);
    } catch (e) { odd.push(`Splunk's "${story.name}" story couldn't be turned into a guide: ${e.message}`); }
  }
  return guides.sort((a, b) => (a.date < b.date ? 1 : -1));
}

// The guides we made from an older release that would be different now.
export function outOfDate(data, source, now, ours) {
  const bare = (t) => t.replaceAll(source.commit, "").replaceAll(now.commit, "").replace(/, version [\d.]+ \(/, "");
  return Object.entries(source.imported).filter(([title, about]) => {
    const story = data.stories.find((s) => s.name === title);
    return !story || bare(toGuide(story, data, now, about).text ?? "") !== bare(ours[about.name]);
  }).map(([, about]) => about.name);
}

async function fromSplunk(source, index) {
  const { folder, version, commit } = await newestCopy("splunk", source);
  sameLicense(source, await readFile(join(folder, "LICENSE")));
  const data = await loadSplunk(folder);
  const now = { ...source, version, commit };
  const odd = [];
  const guides = splunkGuides(data, now, index, odd);
  const names = Object.values(source.imported).map((about) => about.name);
  const ours = Object.fromEntries(await Promise.all(names.map(async (n) => [n, await readFile(new URL(`public/skills/${n}/SKILL.md`, ROOT), "utf8")])));
  return {
    guides: guides.slice(0, AT_ONCE),
    odd,
    notes: [`Splunk ${version}: ${guides.length} more stories could become guides. The ${AT_ONCE} newest are in this report.`, ...outOfDate(data, source, now, ours).map((n) => `${n} is different in this release. See "Update a guide" in docs/growing.md.`)],
  };
}

// ---------- The original library ----------

async function fromLibrary(index) {
  const raw = (path) => text(`https://raw.githubusercontent.com/${LIBRARY.repo}/${path}`);
  const { sha, tree, truncated } = await json(`https://api.github.com/repos/${LIBRARY.repo}/git/trees/HEAD?recursive=1`);
  if (truncated) throw new Error("GitHub sent only part of its file list");
  sameLicense(LIBRARY, await raw("HEAD/LICENSE"));
  const ours = new Set(index.skills.map((s) => s.name));
  const names = tree.map((f) => /^skills\/([a-z0-9-]+)\/SKILL\.md$/.exec(f.path)?.[1]).filter((n) => n && !ours.has(n));
  const guides = await Promise.all(names.slice(0, 20).map(async (name) => ({ name, text: tidyGuide(await raw(`HEAD/skills/${name}/SKILL.md`)), from: "the original library" })));
  return { guides, notes: [`Original library (${sha.slice(0, 7)}): ${names.length || "no"} new guides.`] };
}

// ---------- Projects whose guides we wrote by hand ----------

const codeBlocks = (markdown) => [...markdown.matchAll(/^```[ \t]*\w*[ \t]*\n([^]*?)\n?```/gm)].map((m) => m[1]);

// The guides made from something that's different now, and what that is. sources.json
// has the SHA-256 of each file we used, or of one code block in it ("file.md#2").
// read: async (path) => the file's text now, or null if it's gone.
export async function changedGuides({ imported }, read) {
  const files = new Map();
  const fileNow = (path) => { if (!files.has(path)) files.set(path, read(path)); return files.get(path); };
  const isSame = async ([part, hash]) => {
    const [path, block] = part.split("#");
    const now = (await fileNow(path))?.replace(/\r\n/g, "\n");
    return sha256((block ? codeBlocks(now ?? "")[block - 1] : now) ?? "") === hash;
  };
  const guides = await Promise.all(imported.map(async ({ name, from }) => {
    const parts = Object.entries(from), same = await Promise.all(parts.map(isSame));
    return { name, changed: parts.filter((_, i) => !same[i]).map(([part]) => part) };
  }));
  return guides.filter((g) => g.changed.length);
}

async function fromProject(source) {
  const raw = (path) => text(`https://raw.githubusercontent.com/${repoOf(source)}/HEAD/${path.split("/").map(encodeURIComponent).join("/")}`);
  sameLicense(source, await raw(source.licenseFile ?? "LICENSE"));
  const changed = await changedGuides(source, (path) => raw(path).catch((e) => { if (e.message.endsWith(" 404")) return null; throw e; }));
  return changed.length
    ? changed.map((g) => `${source.name}: ${g.name} was made from something that changed (${g.changed.join(", ")}). See "Update a guide" in docs/growing.md.`)
    : [`${source.name}: nothing we used has changed.`];
}

// ---------- New projects, by name only ----------

const safeName = (s) => String(s).replace(/[^\w./@-]/g, "").slice(0, 80);

async function newProjects(seen, used) {
  const since = new Date(Date.now() - 180 * 86_400_000).toISOString().slice(0, 10);
  const found = new Map();
  for (const q of PROJECTS) {
    const { items } = await json(`https://api.github.com/search/repositories?${new URLSearchParams({ q: `${q} stars:>=100 pushed:>${since} archived:false`, sort: "stars", per_page: "50" })}`);
    for (const r of items) if (OPEN.has(r.license?.spdx_id) && !used.has(r.full_name)) found.set(safeName(r.full_name), `${r.stargazers_count} stars, ${r.license.spdx_id}`);
  }
  for (const search of SERVERS) {
    const { servers } = await json(`https://registry.modelcontextprotocol.io/v0/servers?${new URLSearchParams({ search, version: "latest", limit: "100" })}`);
    for (const { server } of servers) if (!server.name.startsWith("dev.risks/")) found.set(safeName(server.name), "MCP Registry");
  }
  return { all: [...found.keys()], fresh: [...found].filter(([name]) => !seen.has(name)) };
}

// ---------- Tests ----------

const entryOf = (guide) => {
  const h = parse(splitGuide(guide).header);
  const list = (v) => [v ?? []].flat().map(String);
  return { name: h.name, description: h.description.replace(/\s+/g, " ").trim(), subdomain: h.subdomain, tags: list(h.tags), mitre_attack: list(h.mitre_attack), nist_csf: list(h.nist_csf), atlas_techniques: list(h.atlas_techniques), nist_ai_rmf: list(h.nist_ai_rmf) };
};

async function isGone(url) {
  try {
    const res = await fetch(url, { signal: AbortSignal.timeout(20_000), headers: { "user-agent": "Mozilla/5.0 (compatible; link check)" } });
    await res.body?.cancel();
    return res.status === 404 || res.status === 410;
  } catch (e) {
    return e.cause?.code === "ENOTFOUND"; // the site itself is gone; anything else may be a passing problem
  }
}

// What a person should know before saying yes. Two empty lists mean it passed every test.
export async function examine({ name, text: guide }, index, today, gone = isGone) {
  const problems = guideProblems(name, guide);
  if (problems.length) return { problems, look: [] };
  const entry = entryOf(guide);
  const look = [...new Set(guideWarnings(guide).map(([what]) => what))].map((what) => `it has ${what}`);
  const { places, pushedOut } = backtest(entry, index, today);
  if (places.some((p) => p !== 1)) look.push(`it isn't first for all of its own searches (places ${places.map((p) => p || "none").join(", ")})`);
  if (pushedOut.length) look.push(`it pushes ${[...new Set(pushedOut.map((p) => p.guide))].join(", ")} out of first place`);
  const known = new Set(index.skills.flatMap((s) => s.mitre_attack));
  const ids = entry.mitre_attack.filter((id) => !known.has(id));
  const madeUp = (await Promise.all(ids.map(async (id) => [id, await gone(`https://attack.mitre.org/techniques/${id.replace(".", "/")}/`)]))).filter(([, bad]) => bad).map(([id]) => id);
  if (madeUp.length) look.push(`MITRE has no technique ${madeUp.join(", ")}`);
  const links = [...new Set(guide.split(/^## References\s*$/m)[1]?.match(/https:\/\/[^\s)>\]]+/g) ?? [])].filter((l) => !l.startsWith("https://github.com/splunk/"));
  const dead = (await Promise.all(links.slice(0, 20).map(async (l) => [l, await gone(l)]))).filter(([, bad]) => bad).map(([l]) => l);
  if (dead.length) look.push(`dead links: ${dead.join(", ")}`);
  return { problems, look };
}

// ---------- The report ----------

async function main() {
  const { splunk, ...projectsByHand } = JSON.parse(await readFile(new URL("growth/sources.json", ROOT), "utf8"));
  const byHand = Object.values(projectsByHand);
  const index = JSON.parse(await readFile(new URL("src/skills-index.json", ROOT), "utf8"));
  const stateFile = new URL("growth-state.json", OUT);
  const state = existsSync(stateFile) ? JSON.parse(await readFile(stateFile, "utf8")) : { shown: [], projects: [] };

  const notes = [], failed = [], candidates = [];
  let projects = { all: [], fresh: [] };
  await Promise.all([
    fromSplunk(splunk, index).then((r) => { candidates.push(...r.guides); notes.push(...r.notes); failed.push(...r.odd); }).catch((e) => failed.push(`Splunk: ${e.message}`)),
    fromLibrary(index).then((r) => { candidates.push(...r.guides); notes.push(...r.notes); }).catch((e) => failed.push(`Original library: ${e.message}`)),
    ...byHand.map((source) => fromProject(source).then((lines) => notes.push(...lines)).catch((e) => failed.push(`${source.name}: ${e.message}`))),
    newProjects(new Set(state.projects), new Set([LIBRARY.repo, ...[splunk, ...byHand].map(repoOf)])).then((r) => { projects = r; }).catch((e) => failed.push(`Search for new projects: ${e.message}`)),
  ]);

  const today = firstPlaces(index);
  const folder = new URL("candidates/", OUT);
  await rm(folder, { recursive: true, force: true });
  await mkdir(folder, { recursive: true });
  const ready = [], closer = [];
  for (const c of candidates) {
    const { problems, look } = await examine(c, index, today);
    const line = `**${c.name}** (${state.shown.includes(c.name) ? "KNOWN" : "NEW"}), made from ${c.from}`;
    if (problems.length) { closer.push(`${line}. Can't be used as it is: ${problems.join("; ")}`); continue; }
    await writeFile(new URL(`${c.name}.md`, folder), c.text);
    (look.length ? closer : ready).push(look.length ? `${line}. Check: ${look.join("; ")}` : line);
  }
  // Microsoft Defender sometimes removes a guide that quotes an attack.
  const kept = await readdir(folder);
  const removed = candidates.filter((c) => !guideProblems(c.name, c.text).length && !kept.includes(`${c.name}.md`)).map((c) => `${c.name}: its file is gone, probably removed by Microsoft Defender`);

  const first = !state.projects.length;
  const byStars = projects.fresh.filter(([, about]) => about.includes("stars")).sort((a, b) => parseInt(b[1]) - parseInt(a[1]));
  const servers = projects.fresh.filter(([, about]) => !about.includes("stars"));
  const section = (title, lines) => (lines.length ? `\n## ${title}\n\n${lines.map((l) => `- ${l}`).join("\n")}\n` : "");
  const report = `# risks.dev growth report, ${new Date().toLocaleString("en-US")}

${ready.length + closer.length} guides to look at. Nothing was added, committed or deployed. The files are in dashboard/output/candidates/.
${section("Passed every test", ready)}${section("Need a closer look", closer)}${section("Problems", [...failed, ...removed])}${section("Sources", notes)}${section(`${first ? "Popular" : "New"} projects with an open license (names only, nobody has looked at them)`, byStars.slice(0, 15).map(([name, about]) => `${name}: ${about}`))}${section("New security servers in the MCP Registry (names only)", first ? [`${servers.length} noted. From now on, only new ones are listed here.`] : servers.slice(0, 25).map(([name]) => name))}`;
  await writeFile(new URL("growth.md", OUT), report);
  await writeFile(stateFile, JSON.stringify({ at: new Date().toISOString(), shown: [...new Set([...state.shown, ...candidates.map((c) => c.name)])], projects: [...new Set([...state.projects, ...projects.all])] }, null, 2));
  console.log(report);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) await main();

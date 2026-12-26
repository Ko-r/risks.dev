// Turns a story from Splunk Security Content (Apache-2.0) into one guide: what it
// covers, the logs it needs, and its searches with Splunk's macros written out.
// Nothing about what a search looks for is changed.
//
// Usage: node growth/splunk.mjs [folder with a copy of splunk/security_content]
// It rewrites the guides listed under "imported" in growth/sources.json. Without a
// folder it uses the copy that `npm run grow` keeps.
import { execFileSync } from "node:child_process";
import { mkdir, readdir, readFile, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parse, stringify } from "yaml";
import { guideProblems } from "../scripts/check-guide.mjs";

const MAX_SIZE = 28_000; // characters of searches, so an AI app can read the whole guide at once

// Splunk's types, strongest first.
const KINDS = {
  TTP: ["Strong sign", "a known attacker method. Look into every result."],
  Anomaly: ["Unusual", "can be normal. Compare it with what's usual for you."],
  Hunting: ["Broad", "meant for hunting. Expect many normal results."],
};

export async function loadSplunk(folder) {
  const all = async (part) => {
    const files = (await readdir(join(folder, part), { recursive: true })).filter((f) => f.endsWith(".yml"));
    return Promise.all(files.map(async (f) => ({ path: `${part}/${f.replaceAll("\\", "/")}`, ...parse(await readFile(join(folder, part, f), "utf8")) })));
  };
  const [stories, detections, macros] = await Promise.all(["stories", "detections", "macros"].map(all));
  return { stories, detections, macros: new Map(macros.map((m) => [m.name, m])) };
}

// Without Splunk's ```comments``` and its `..._filter` macros, a place for people to add their own exclusions.
const plain = (search) => search.replace(/```[^]*?```/g, "").replace(/\|?\s*`\w+_filter`/g, "");

// Replaces `macros` with what they stand for. Throws if one isn't known.
export function expand(search, macros) {
  let text = plain(search);
  for (let depth = 0; text.includes("`"); depth++) {
    if (depth > 5) throw new Error("its macros don't end");
    text = text.replace(/`(\w+)(?:\(([^`]*)\))?`/g, (_, name, given = "") => {
      const values = given.split(",").map((v) => v.trim().replace(/^"|"$/g, ""));
      // From Splunk's own Common Information Model add-on.
      if (name === "drop_dm_object_name") return `rename "${values[0]}.*" as "*"`;
      const macro = macros.get(name);
      if (!macro) throw new Error(`it uses a macro that isn't in the project: ${name}`);
      const written = (macro.arguments ?? []).reduce((t, arg, i) => t.replaceAll(`$${arg}$`, () => values[i]), macro.definition);
      return / OR /.test(written) && !written.startsWith("(") ? `(${written})` : written;
    });
    if (/`[^`]*$/.test(text) && (text.match(/`/g).length % 2)) throw new Error("it has an unfinished macro");
  }
  return text;
}

// One command to a line. Pipes inside quotes belong to a pattern, so they stay.
export function layout(search) {
  if (search.trim().includes("\n")) return search.split("\n").map((l) => l.trimEnd()).filter(Boolean).join("\n").trim();
  let out = "", quoted = false;
  for (let i = 0; i < search.length; i++) {
    const c = search[i];
    if (c === "\\" && quoted) { out += c + (search[++i] ?? ""); continue; }
    if (c === '"') quoted = !quoted;
    out += c === "|" && !quoted ? "\n|" : c;
  }
  return out.split("\n").map((l) => l.trim()).filter(Boolean).join("\n");
}

const oneLine = (s) => String(s ?? "").replace(/\s+/g, " ").trim();
// Sentences about Splunk's macros and filters don't apply once those are written out.
const withoutMacros = (s) => oneLine(s).split(/(?<=[.!?]) (?=[A-Z])/).filter((x) => !/\bmacros?\b|\w_filter\b|\bbuilt[- ]in filter|\badjust the filter\b/i.test(x)).join(" ").replace(/ marker\.$/, "");
const USUAL = /^(?:no false positives have been identified at this time|limited false positives in most environments, however tune as needed|false positives (?:may|are) (?:be )?(?:present|possible))\.?$/i;

// True if a search counts over its whole time range and compares that with a limit.
function countsWholeRange(spl) {
  const limit = spl.search(/\|\s*(?:where|search)\b[^|]*[<>]=?\s*\d/i);
  const groups = [...spl.slice(0, Math.max(limit, 0)).matchAll(/\bby\b([^|]*)/gi)].at(-1)?.[1];
  return groups !== undefined && !/\b_time\b/.test(groups);
}

// Returns the parts of Splunk's search that aren't in the guide, or aren't in the same order.
export function lostParts(guide, search) {
  const flat = (text) => text.replace(/\s+/g, " ").replace(/ ?\| ?/g, "|").trim();
  const text = flat(guide);
  let from = 0;
  return plain(search).split(/`[^`]*`/).map(flat).filter((part) => {
    const at = text.indexOf(part, from);
    if (at >= 0) from = at + part.length;
    return at < 0;
  });
}

// Keeps texts that say something the earlier ones don't.
function different(texts) {
  const kept = [];
  for (const text of texts) {
    const words = new Set(text.toLowerCase().match(/[a-z0-9]{4,}/g));
    if (words.size && !kept.some((k) => [...words].filter((w) => k.words.has(w)).length / words.size > 0.6)) kept.push({ text, words });
  }
  return kept.map((k) => k.text);
}

// Returns { name, text, strong, left }: the guide, how many of its searches are
// strong signs, and the searches left out with the reason. No text means too few searches.
export function toGuide(story, { detections, macros }, source, about) {
  const link = (path) => `${source.url}/blob/${source.commit}/${path}`;
  const left = [];
  const searches = [];
  for (const d of detections.filter((d) => d.analytic_story?.includes(story.name))) {
    const why =
      d.status !== "production" ? "Splunk marks it as experimental" :
      !KINDS[d.type] ? "it needs results from other searches in Splunk Enterprise Security" :
      /\b(?:input)?lookup\b/.test(plain(d.search)) ? "it needs a table from Splunk's app" :
      !d.tests?.length ? "Splunk has no test for it" : null;
    if (why) { left.push({ d, why }); continue; }
    try {
      searches.push({ d, spl: layout(expand(d.search, macros)) });
    } catch (e) {
      left.push({ d, why: e.message });
    }
  }
  const rank = Object.keys(KINDS);
  searches.sort((a, b) => rank.indexOf(a.d.type) - rank.indexOf(b.d.type) || (a.d.name < b.d.name ? -1 : 1));

  const section = ({ d, spl }) => {
    const alarms = withoutMacros(d.known_false_positives);
    const notes = [
      countsWholeRange(spl) && "**Time range:** a day or less at a time. This search counts over the whole range, so a longer one also catches normal use.",
      about.notes?.[d.name] && `**Known gap:** ${about.notes[d.name]}`,
      alarms && !USUAL.test(alarms) && `**False alarms:** ${alarms}`,
    ].filter(Boolean);
    return `### ${d.name}

**${KINDS[d.type][0]}.** ${(d.mitre_attack_id ?? []).join(", ")}. [Source and test](${link(d.path)})

${withoutMacros(d.description)}

\`\`\`spl
${spl}
\`\`\`
${notes.map((n) => `\n${n}\n`).join("")}`;
  };
  // If the guide would be too long, leave out the longest of the weakest searches.
  const shown = [...searches];
  while (shown.reduce((sum, s) => sum + section(s).length, 0) > MAX_SIZE) {
    const weakest = shown.filter((s) => s.d.type === shown.at(-1).d.type);
    const longest = weakest.reduce((a, b) => (section(b).length > section(a).length ? b : a));
    shown.splice(shown.indexOf(longest), 1);
    left.push({ d: longest.d, why: "to keep this guide short" });
  }
  if (shown.length < 3) return { name: about.name, text: null, strong: 0, left };
  for (const s of shown) if (lostParts(section(s), s.d.search).length) throw new Error(`${s.d.name}: part of the search got lost`);

  // Where the searches read from: the logs named at the start of each one, or a data model.
  const raw = [...new Set(shown.map((s) => /^(?:\((?:sourcetype|eventtype|source|index)\s*=[^)]*\)|(?:sourcetype|eventtype|source|index)\s*=\s*(?:"[^"]*"|[^\s|]+))/.exec(s.spl)?.[0]).filter(Boolean))];
  const models = [...new Set(shown.flatMap((s) => [...s.spl.matchAll(/datamodel\s*=\s*"?([\w.]+)/gi)].map((m) => m[1])))];
  const checks = [...raw.map((r) => `${r}\n| stats count by sourcetype, host`), ...models.map((m) => `| tstats count from datamodel=${m} by sourcetype`)];

  const header = {
    name: about.name,
    description: about.description.replace("{count}", shown.length),
    domain: "cybersecurity",
    subdomain: about.subdomain,
    tags: [...new Set(["splunk", "spl", "siem", "detection", ...about.tags])],
    version: "1.0",
    author: [...new Set([story, ...shown.map((s) => s.d)].flatMap((x) => x.author.split(/,| and /)).map((a) => a.trim()).filter((a) => a && a !== "Splunk" && a !== "Inc"))].concat("Splunk").join(", "),
    license: source.license,
    source: link(story.path),
    mitre_attack: [...new Set(shown.flatMap((s) => s.d.mitre_attack_id ?? []))].sort(),
  };
  const kinds = rank.filter((k) => shown.some((s) => s.d.type === k));
  const text = `---
${stringify(header, { lineWidth: 0, defaultStringType: "PLAIN", defaultKeyType: "PLAIN" }).trimEnd().replace(/^version: .*$/m, "version: '1.0'")}
---

# ${about.title}

> **Note from risks.dev:** This guide was made from the "${story.name}" story in [${source.name}](${source.url}), version ${source.version.replace(/^v/, "")} (${source.copyright}, Apache License 2.0). We put its searches in one guide, wrote out Splunk's macros and added the steps around them. What each search looks for is unchanged.

## When to Use

${withoutMacros(story.description)}

${withoutMacros(story.narrative)}

Use it to look back through your logs for this activity, or to build alerts for it.

## Prerequisites

- Splunk Enterprise, Splunk Cloud or Splunk Enterprise Security, and permission to search these logs
- Logs the searches can use: ${[...new Set(shown.flatMap((s) => s.d.data_source ?? []))].join("; ")}
${different(shown.map((s) => withoutMacros(s.d.how_to_implement))).map((t) => `- ${t}`).join("\n")}

## Workflow

### Step 1: Check that the logs are there

${checks.map((c) => `\`\`\`spl\n${c}\n\`\`\``).join("\n\n")}

If nothing comes back, fix the log collection first. Without the logs, an empty result below doesn't mean you're safe. Your source types can have other names, so change them here and in the searches if needed.

### Step 2: Run the searches

Start with the last 30 days, or less where a search says so. The ${shown.length} searches are under [Searches](#searches), strongest first. Each is marked:

${kinds.map((k) => `- **${KINDS[k][0]}**: ${KINDS[k][1]}`).join("\n")}

### Step 3: Look into each result

1. Write down the time, the system, the account and the command or event.
2. Ask the person responsible whether it was planned work.
3. Run the other searches for the same system and account. Several results together say much more than one.
4. If it looks like an attack, start your incident response plan before you change anything, so evidence isn't lost.

### Step 4: Turn the useful searches into alerts

1. Load Splunk's sample log for the search into a test index. "Source and test" links to it, under \`tests\`. Check that the search finds it.
2. Save the search as an alert. Splunk's own default is every hour, over the last hour.
3. Leave out normal activity one case at a time, and write down why.
4. Repeat the test after every change to the search or the logs.

## Searches

${shown.map(section).join("\n")}
${left.length ? `## Left Out\n\nThese searches belong to the same story but aren't here:\n\n${left.map(({ d, why }) => `- [${d.name}](${link(d.path)}): ${why}`).join("\n")}\n\n` : ""}## Verification

- [ ] Step 1 returns recent logs from every system you expect
- [ ] Every search you use as an alert finds Splunk's sample log
- [ ] Every result has been explained or passed to incident response
- [ ] Every exclusion has a reason and an owner

## References

- [${source.name}: ${story.name}](${link(story.path)})
${(story.references ?? []).filter((r) => /^https:\/\/\S+$/.test(r)).slice(0, 6).map((r) => `- ${r}`).join("\n")}
`;
  return { name: about.name, text, strong: shown.filter((s) => s.d.type === "TTP").length, left };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { splunk } = JSON.parse(await readFile(new URL("sources.json", import.meta.url), "utf8"));
  const folder = resolve(process.argv[2] ?? join(homedir(), ".risks-dev", "sources", "splunk"));
  const commit = execFileSync("git", ["-C", folder, "rev-parse", "HEAD"], { encoding: "utf8" }).trim();
  if (commit !== splunk.commit) throw new Error(`the copy in ${folder} is at commit ${commit}. Put that commit and its version in growth/sources.json first`);
  const data = await loadSplunk(folder);
  for (const [title, about] of Object.entries(splunk.imported)) {
    const { name, text, left } = toGuide(data.stories.find((s) => s.name === title), data, splunk, about);
    const problems = text ? guideProblems(name, text) : ["too few searches can be used"];
    if (problems.length) throw new Error(`${name}: ${problems.join("; ")}`);
    const out = new URL(`../public/skills/${name}/`, import.meta.url);
    await mkdir(out, { recursive: true });
    await writeFile(new URL("SKILL.md", out), text);
    console.log(`${name}: ${text.length} characters, ${left.length} searches left out`);
  }
}

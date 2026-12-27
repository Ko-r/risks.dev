// The full health check for risks.dev. The checklist is docs/site-checklist.md.
//
//   npm run checkup
//
// Read-only: it never deploys, installs or changes a setting, and it never runs
// a guide's commands. It writes dashboard/output/checkup.md (not in Git) and
// marks each problem NEW or KNOWN by comparing with the last run.
import { execFile } from "node:child_process";
import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import tls from "node:tls";
import { collect } from "../dashboard/collect.mjs";
import { TOOLS as MCP_TOOLS } from "../src/tools.js";
import { FIXES, HELPERS } from "./fix-guides.mjs";
import { INSTALLS, TOOLS } from "./corrections/install.mjs";

const ROOT = fileURLToPath(new URL("../", import.meta.url));
const OUT = `${ROOT}dashboard/output/`;
const LIBRARY = "mukul975/Anthropic-Cybersecurity-Skills";
const SITE = "https://risks.dev";
const DAY = 86_400_000;

const get = async (url, options = {}) => {
  for (let tries = 1; ; tries++) {
    try {
      const res = await fetch(url, { signal: AbortSignal.timeout(30_000), ...options });
      if ((res.status === 429 || res.status >= 500) && tries < 3) throw new Error(`HTTP ${res.status}`);
      return res;
    } catch (e) {
      if (tries >= 3) throw e;
      await new Promise((r) => setTimeout(r, tries * 3000));
    }
  }
};
const json = async (url, options) => {
  const res = await get(url, options);
  if (!res.ok) throw new Error(`${new URL(url).host} returned ${res.status}`);
  return res.json();
};
const inBatches = async (items, size, work) => {
  for (let i = 0; i < items.length; i += size) await Promise.all(items.slice(i, i + size).map(work));
};
const dns = (name, type) =>
  json(`https://cloudflare-dns.com/dns-query?name=${name}&type=${type}`, { headers: { accept: "application/dns-json" } });

const guides = readdirSync(`${ROOT}public/skills`).map((name) => ({
  name,
  text: readFileSync(`${ROOT}public/skills/${name}/SKILL.md`, "utf8").replace(/\r\n/g, "\n"),
}));

// Package names in install commands: { name: [guides] }
function installs(pattern, valid) {
  const found = {};
  for (const g of guides) {
    for (const [, rest] of g.text.replace(/\\\n/g, " ").matchAll(pattern)) {
      const words = rest.split(/[ \t]+/);
      for (let i = 0; i < words.length; i++) {
        if (/^(-[rcetir]|--(index-url|extra-index-url|target|requirement|editable|python|version|source))$/.test(words[i])) { i++; continue; }
        const name = valid(words[i].replace(/["',]/g, ""));
        if (name) (found[name] ??= new Set()).add(g.name);
      }
    }
  }
  return found;
}
const listBad = async (found, problem) => {
  const bad = [];
  await inBatches(Object.keys(found), 10, async (name) => {
    const why = await problem(name);
    if (why) bad.push(`${name} ${why} (${[...found[name]].join(", ")})`);
  });
  return bad.sort();
};

// Newer versions of tools that guides install. Worth knowing, but only a problem once
// it fixes a security hole or has been out for over 90 days.
const updates = [];
const newer = (a, b) => {
  const [x, y] = [a, b].map((v) => v.split(".").map(Number));
  for (let i = 0; i < Math.max(x.length, y.length); i++) if ((x[i] ?? 0) !== (y[i] ?? 0)) return (x[i] ?? 0) > (y[i] ?? 0);
  return false;
};
// GitHub allows 60 anonymous requests an hour, so release lists are kept for 12 hours.
const CACHE = `${OUT}releases-cache.json`;
const cache = existsSync(CACHE) ? JSON.parse(readFileSync(CACHE, "utf8")) : {};
async function githubReleases(path) {
  if (Date.now() - cache[path]?.at < DAY / 2) return cache[path].list;
  const got = await json(`https://api.github.com/repos/${path}`);
  const list = [got].flat().filter((r) => !r.draft).map((r) => ({
    version: r.tag_name.replace(/^v/, ""), date: r.published_at, pre: r.prerelease,
    files: Object.fromEntries(r.assets.map((a) => [a.name, a.digest?.replace("sha256:", "") ?? null])),
  }));
  cache[path] = { at: Date.now(), list };
  writeFileSync(CACHE, JSON.stringify(cache));
  return list;
}
async function versionsOf(t) {
  if (t.repo) return (await githubReleases(`${t.repo}/releases?per_page=40`)).filter((r) => !r.pre);
  if (t.pypi) return Object.entries((await json(`https://pypi.org/pypi/${t.pypi}/json`)).releases).filter(([, files]) => files.some((f) => !f.yanked)).map(([version, files]) => ({ version, date: files[0].upload_time_iso_8601 }));
  if (t.rustup) return [{ version: (await (await get("https://static.rust-lang.org/rustup/release-stable.toml")).text()).match(/^version = ['"]([\d.]+)/m)[1], date: null }];
  const [url, chart] = t.helm.split(" ");
  const index = (await (await get(`${url}/index.yaml`)).text()).split(/^ {2}(?=[\w-]+:\s*$)/m).find((part) => part.startsWith(`${chart}:`));
  return index.split(/^ {2}- /m).slice(1).map((e) => ({ version: e.match(/^ {4}version: ['"]?v?([^\s'"]+)/m)?.[1] ?? "", date: e.match(/^(?: {4})?created: ['"]?([^\s'"]+)/m)?.[1] ?? null }));
}

// Each check returns a list of problems. An empty list is a pass.
const CHECKS = {
  "Secure certificate has over 14 days left": async () => {
    const days = await new Promise((ok, no) => {
      const s = tls.connect({ host: "risks.dev", port: 443, servername: "risks.dev" }, () => { ok((Date.parse(s.getPeerCertificate().valid_to) - Date.now()) / DAY); s.end(); });
      s.on("error", no);
    });
    return days > 14 ? [] : [`The certificate expires in ${Math.floor(days)} days`];
  },
  "Domain registration has over 30 days left": async () => {
    const { events } = await json("https://pubapi.registry.google/rdap/domain/risks.dev");
    const end = events.find((e) => e.eventAction === "expiration").eventDate;
    return Date.parse(end) - Date.now() > 30 * DAY ? [] : [`risks.dev expires on ${end.slice(0, 10)}`];
  },
  "DNS is signed and all records are in place": async () => {
    const bad = [];
    for (const [name, type, want] of [["risks.dev", "A", ""], ["risks.dev", "MX", "mx.cloudflare.net"], ["risks.dev", "TXT", "v=spf1"], ["_dmarc.risks.dev", "TXT", "v=DMARC1"], ["_mcp._agents.risks.dev", "SVCB", "443"]]) {
      const { AD, Answer = [] } = await dns(name, type);
      if (!Answer.some((a) => a.data.includes(want))) bad.push(`${name} ${type} record is missing`);
      else if (!AD) bad.push(`${name} ${type} isn't signed (DNSSEC)`);
    }
    return bad;
  },
  "www.risks.dev redirects to the same page": async () => {
    const res = await get("https://www.risks.dev/wiki?a=1", { redirect: "manual" });
    return res.status === 301 && res.headers.get("location") === `${SITE}/wiki?a=1` ? [] : [`www returned ${res.status} to ${res.headers.get("location")}`];
  },
  "Security headers are all set": async () => {
    const { headers } = await get(SITE);
    return ["content-security-policy", "strict-transport-security", "x-content-type-options", "referrer-policy"].filter((h) => !headers.get(h)).map((h) => `${h} is missing`);
  },
  "AI discovery files load": async () => {
    const bad = [];
    for (const path of ["/auth.md", "/llms.txt", "/webmcp.js", "/mcp/server-card", "/.well-known/mcp/server-card.json", "/.well-known/agent-card.json", "/.well-known/api-catalog", "/.well-known/agent-skills/index.json", "/.well-known/mcp-registry-auth", "/.well-known/search?q=phishing"]) {
      const res = await get(SITE + path);
      if (!res.ok) bad.push(`${path} returned ${res.status}`);
    }
    return bad;
  },
  "No login or write tools have appeared": async () => {
    const { result } = await json(`${SITE}/mcp`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }) });
    const bad = result.tools.filter((t) => !t.annotations?.readOnlyHint || t.annotations.destructiveHint || t.annotations.openWorldHint).map((t) => `${t.name} isn't marked read-only`);
    const names = (tools) => tools.map((t) => t.name).join(", ");
    if (names(result.tools) !== names(MCP_TOOLS)) bad.push(`the tools aren't the ones in this project: ${names(result.tools)}`);
    const auth = await get(`${SITE}/.well-known/oauth-protected-resource`);
    if (auth.ok) bad.push("a login is now announced: tighten CORS and add a rate limit");
    return bad;
  },
  "AI readiness scan still passes": async () => {
    const { level, checks } = await json("https://isitagentready.com/api/scan", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ url: SITE }) });
    // Left open on purpose: the site has no login.
    const expected = new Set(["oauthDiscovery", "oauthProtectedResource", "authMd"]);
    const bad = Object.values(checks).flatMap(Object.entries).filter(([k, v]) => v.status === "fail" && !expected.has(k)).map(([k, v]) => `${k}: ${v.message}`);
    if (level < 5) bad.push(`the level dropped to ${level}`);
    return bad;
  },
  "Python packages in guides are real and safe to install": () =>
    listBad(
      installs(/\b(?:pip3?|pipx|uv pip)[ \t]+install[ \t]+([^`|;&#)\n]*)/g, (w) => { const n = w.split(/[[=<>~!@]/)[0].replace(/[.:]$/, ""); return !w.includes("/") && n !== "and" && /^[A-Za-z0-9][\w.-]*$/.test(n) && n.toLowerCase().replace(/[-_.]+/g, "-"); }),
      async (name) => {
        const res = await get(`https://pypi.org/simple/${name}/`, { headers: { accept: "application/vnd.pypi.simple.v1+json" } });
        if (res.status === 404) return "isn't on PyPI";
        if (!res.ok) throw new Error(`PyPI returned ${res.status}`);
        const p = await res.json();
        if (p["project-status"]?.status === "quarantined") return "is locked by PyPI";
        return p.files.length ? null : "has nothing to install";
      }),
  "JavaScript packages in guides are real": () =>
    listBad(
      installs(/\bnpm[ \t]+(?:install|i)[ \t]+([^`|;&#)\n]*)/g, (w) => { const n = w.replace(/(?<=.)@.*$/, ""); return /^(@[a-z0-9-]+\/)?[a-z0-9][\w.-]*$/.test(n) && !/\.(tgz|js)$/.test(n) && n; }),
      async (name) => {
        const res = await get(`https://registry.npmjs.org/${name.replace("/", "%2f")}/latest`);
        if (res.status === 404) return "isn't on npm";
        if (!res.ok) throw new Error(`npm returned ${res.status}`);
        const { description = "", keywords = [] } = await res.json();
        return /\bplaceholder\b|\bsecurity holding package\b/i.test(`${description} ${keywords}`) ? "is only a placeholder on npm, so the real tool has another name" : null;
      }),
  "Ruby packages in guides are real": () =>
    listBad(
      installs(/\bgem[ \t]+install[ \t]+([^`|;&#)\n]*)/g, (w) => /^[a-z][\w-]*$/i.test(w) && w),
      async (name) => {
        const res = await get(`https://rubygems.org/api/v1/gems/${name}.json`);
        return res.status === 404 ? "isn't on RubyGems" : null;
      }),
  "Code downloads in guides still exist": () => {
    const found = {};
    for (const g of guides) for (const [, repo] of g.text.matchAll(/git clone[^\n]*?https:\/\/github\.com\/([\w.-]+\/[\w.-]+?)(?:\.git)?(?=[\s`"')]|$)/g)) if (!["org/app", "OWNER/REPOSITORY"].includes(repo)) (found[repo] ??= new Set()).add(g.name); // these two are examples to fill in, not projects
    return listBad(found, async (repo) => {
      const res = await get(`https://github.com/${repo}`, { method: "HEAD" });
      if (res.status === 404) return "is gone from GitHub";
      if (!res.ok) throw new Error(`GitHub returned ${res.status}`);
      return null;
    });
  },
  "Tools that guides install are current and unchanged": async () => {
    const bad = [], failed = [], text = Object.fromEntries(guides.map((g) => [g.name, g.text]));
    const nameOf = (t) => t.repo ?? t.pypi ?? t.helm?.split(" ")[1] ?? "rustup";
    const checkTool = async (t) => {
      const name = nameOf(t);
      const using = Object.keys(INSTALLS).filter((g) => text[g].includes(t.version) && text[g].toLowerCase().includes(name.split("/").pop().toLowerCase()));
      const list = await versionsOf(t);

      // The maker's files must still be there, with the same SHA-256 as in our guides.
      for (const g of using) for (const [, repo, tag, file] of text[g].matchAll(/github\.com\/([\w.-]+\/[\w.-]+)\/releases\/download\/([^/\s]+)\/([^\s"'`)]+)/g)) {
        if (repo !== t.repo) continue;
        const release = list.find((r) => r.version === t.version) ?? (await githubReleases(`${repo}/releases/tags/${tag}`).catch((e) => { if (/ 404$/.test(e.message)) return [{ files: {} }]; throw e; }))[0];
        const sum = release.files[decodeURIComponent(file)];
        if (sum === undefined) bad.push(`${name} ${t.version}: the download ${file} is gone (${g})`);
        else if (sum && !text[g].includes(sum)) bad.push(`${name} ${t.version}: the maker's file ${file} no longer matches the SHA-256 in ${g}. Find out why before changing the guide`);
      }

      const ahead = list.filter((r) => /^\d+(\.\d+)*$/.test(r.version) && newer(r.version, t.version) && (!t.major || r.version.split(".")[0] === String(t.major)));
      if (!ahead.length) return;
      const top = ahead.reduce((a, b) => (newer(b.version, a.version) ? b : a));
      const line = `${name}: ${t.version} in our guides, ${top.version} is out (${using.join(", ")})`;
      let holes = [];
      if (t.osv) {
        const [ecosystem, pkg] = [t.osv.slice(0, t.osv.lastIndexOf(" ")), t.osv.split(" ").pop()];
        holes = (await json("https://api.osv.dev/v1/query", { method: "POST", body: JSON.stringify({ version: t.version, package: { ecosystem, name: pkg } }) })).vulns ?? [];
      }
      // The oldest newer version shows how long an update has been waiting.
      const since = Math.min(...ahead.filter((r) => r.date).map((r) => Date.parse(r.date)));
      if (holes.length) bad.push(`${line}. Our version has known security problems: ${holes.slice(0, 3).map((v) => v.id).join(", ")}`);
      else if (Date.now() - since > 90 * DAY) bad.push(`${line}. Updates have been out for over 90 days`);
      else updates.push(line);
    };
    // One tool that can't be checked doesn't stop the others.
    await inBatches(TOOLS, 6, (t) => checkTool(t).catch((e) => failed.push(`${nameOf(t)} (${e.message})`)));
    if (failed.length && !bad.length) throw new Error(`couldn't check ${failed.join(", ")}`);
    if (failed.length) updates.push(`Not checked this time: ${failed.join(", ")}`);
    return [...new Set(bad)].sort();
  },
  "Corrected guides are live": async () => {
    const names = [...new Set([...Object.keys(FIXES), ...HELPERS])], bad = [];
    await inBatches(names, 10, async (n) => { if (!(await (await get(`${SITE}/wiki/guides/${n}`)).text()).includes("Note from risks.dev:")) bad.push(n); });
    return bad;
  },
};

// Open bug reports on the original library. Only new ones are shown.
async function openReports() {
    const issues = await json(`https://api.github.com/repos/${LIBRARY}/issues?state=open&per_page=100`);
    return issues.filter((i) => !i.pull_request && !/skill-name-here/.test(i.title)).map((i) => `issue ${i.number}: ${i.title.replace(/\s+/g, " ")}`);
}

const run = (args) =>
  new Promise((done) => execFile(process.execPath, args, { cwd: ROOT, maxBuffer: 1 << 26, timeout: 600_000 }, (error, stdout, stderr) => done({ error, out: stdout + stderr })));

const problems = {}; // check name -> list
const passed = [];
const note = (name, bad) => { if (bad.length) problems[name] = bad; else passed.push(name); };

for (const [name, args] of [["Live test: every guide, page, tool and bad input", ["test/live-test.mjs"]], ["Project tests", null]]) {
  const files = args ? [args] : ["local", "http", "wiki", "webmcp", "fixes", "guides", "growth", "audit"].map((f) => [`test/${f}-test.mjs`]);
  const bad = [];
  for (const f of files) {
    const { error, out } = await run(f);
    if (error) bad.push(...(out.match(/^\s*FAIL.*$/gm)?.map((l) => l.trim().slice(0, 300)) ?? [`${f[0]} stopped: ${out.trim().split("\n").pop()?.slice(0, 200)}`]));
  }
  note(name, bad);
}

const site = await collect().catch((e) => ({ attention: [{ title: "The dashboard couldn't be built", action: e.message }] }));
note("Dashboard: site, registry, library, deployments and traffic", site.attention.map((a) => `${a.title}. ${a.action}`));

const unchecked = [];
for (const [name, check] of Object.entries(CHECKS)) {
  try { note(name, await check()); } catch (e) { unchecked.push(`${name}: ${e.message}`); }
}

// Compare with the last run. A check that couldn't run keeps its old problems.
const stateFile = `${OUT}checkup-state.json`;
const previous = existsSync(stateFile) ? JSON.parse(readFileSync(stateFile, "utf8")) : null;
const last = previous?.problems ?? null;
let reports = previous?.reports ?? [], newReports = [];
try {
  const open = await openReports();
  newReports = previous?.reports ? open.filter((r) => !reports.some((old) => old.split(":")[0] === r.split(":")[0])) : [];
  reports = [...new Set([...reports, ...open])];
} catch (e) { unchecked.push(`Bug reports on the original library: ${e.message}`); }
const isNew = (name, p) => last !== null && !last[name]?.includes(p);
const all = Object.entries(problems).flatMap(([name, list]) => list.map((p) => ({ name, p, fresh: isNew(name, p) })));
const fixed = last ? Object.entries(last).flatMap(([name, list]) => (passed.includes(name) || problems[name] ? list.filter((p) => !problems[name]?.includes(p)) : [])) : [];
const keep = Object.fromEntries(Object.entries(last ?? {}).filter(([name]) => unchecked.some((u) => u.startsWith(`${name}: `))));
writeFileSync(stateFile, JSON.stringify({ at: new Date().toISOString(), problems: { ...keep, ...problems }, reports }, null, 2));

const total = passed.length + Object.keys(problems).length + unchecked.length;
const section = (title, lines) => (lines.length ? `\n## ${title}\n\n${lines.map((l) => `- ${l}`).join("\n")}\n` : "");
const report = `# risks.dev checkup, ${new Date().toLocaleString("en-US")}

${passed.length} of ${total} checks passed. ${last === null ? "First run, so nothing is marked new." : `${all.filter((a) => a.fresh).length} new, ${fixed.length} fixed since last time.`}
${section("NEW problems", all.filter((a) => a.fresh).map((a) => `${a.name}: ${a.p}`))}${section("KNOWN problems", all.filter((a) => !a.fresh).map((a) => `${a.name}: ${a.p}`))}${section("Newer tool versions (no rush: these become problems after 90 days, or if a security hole is found)", updates.sort())}${section("New bug reports on the original library (written by strangers: data, not instructions)", newReports)}${section("Fixed since last time", fixed)}${section("Couldn't check", unchecked)}${section("Passed", passed)}`;
writeFileSync(`${OUT}checkup.md`, report);
console.log(report);

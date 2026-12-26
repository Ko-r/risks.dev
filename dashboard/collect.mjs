// Collects the state of risks.dev and writes a private dashboard.
//
//   npm run dashboard
//
// Output goes to dashboard/output/ (not in Git, never deployed):
//   index.html     the dashboard, open it in a browser
//   latest.json    everything from the last run
//   history.json   daily traffic totals, kept across runs
//
// It only reads. It never deploys, publishes or changes a setting.
//
// Traffic needs a read-only Cloudflare token (Account Analytics: Read and Zone
// Analytics: Read) saved in ~/.risks-dev/cloudflare-token.txt. Without it, every
// other section still works.
//
// Privacy: only totals are stored. Visitor IP addresses are never requested or
// saved, to match https://risks.dev/privacy.

import { execFile } from "node:child_process";
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { COMMIT } from "../scripts/fix-guides.mjs";
import { SERVER_INFO } from "../src/mcp.js";
import { TOOLS } from "../src/tools.js";
import { render } from "./render.mjs";

const SITE = "https://risks.dev";
const REGISTRY_NAME = "dev.risks/security-skills";
const LIBRARY = "mukul975/Anthropic-Cybersecurity-Skills";
const ZONE = "5ac1aa34e16cad291593f837ffd5cc04";
const ACCOUNT = "f81f23ae98286184f68f65fb29ad6c06";
const DAILY_LIMIT = 100_000; // Workers Free plan, resets at 00:00 UTC
const BACKFILL_DAYS = 7;

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const OUT = join(ROOT, "dashboard", "output");
const TOKEN_FILE = join(homedir(), ".risks-dev", "cloudflare-token.txt");

const get = (url, options = {}) => fetch(url, { signal: AbortSignal.timeout(20_000), ...options });

async function getJson(url, options) {
  const res = await get(url, options);
  if (!res.ok) throw new Error(`${new URL(url).host} returned ${res.status}`);
  return res.json();
}

// ---------- Site and MCP server ----------

async function rpc(method, params) {
  const { result, error } = await getJson(`${SITE}/mcp`, {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json, text/event-stream" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  if (error) throw new Error(error.message);
  return result;
}

async function dnsRecords(type) {
  const { Answer = [] } = await getJson(`https://cloudflare-dns.com/dns-query?name=risks.dev&type=${type}`, {
    headers: { accept: "application/dns-json" },
  });
  return Answer.map((a) => a.data);
}

const expect = (condition, problem) => {
  if (!condition) throw new Error(problem);
};

const CHECKS = {
  "Website pages load": async () => {
    const paths = ["/", "/support", "/privacy", "/llms.txt", "/robots.txt", "/sitemap.xml", "/.well-known/security.txt"];
    const bad = [];
    for (const path of paths) {
      const res = await get(SITE + path);
      if (res.status !== 200) bad.push(`${path} returned ${res.status}`);
    }
    expect(bad.length === 0, bad.join(", "));
    return `${paths.length} pages and files`;
  },
  "MCP server answers": async () => {
    const started = performance.now();
    const { tools } = await rpc("tools/list");
    const ms = Math.round(performance.now() - started);
    expect(tools.length === TOOLS.length, `expected ${TOOLS.length} tools, found ${tools.length}`);
    return `${tools.length} tools, ${ms} ms`;
  },
  "Search returns guides": async () => {
    const result = await rpc("tools/call", { name: "search_skills", arguments: { query: "kubernetes audit log", limit: 1 } });
    expect(result.content[0].text.includes("analyzing-kubernetes-audit-logs"), "the test search found the wrong guide");
    return "Test search found the right guide";
  },
  "Live version matches this project": async () => {
    const live = (await getJson(`${SITE}/health`)).server.version;
    expect(live === SERVER_INFO.version, `live is ${live}, this project is ${SERVER_INFO.version}`);
    return live;
  },
  "http:// redirects to https://": async () => {
    const res = await get("http://risks.dev/", { redirect: "manual" });
    expect(res.status === 301 && res.headers.get("location")?.startsWith("https://"), `returned ${res.status}`);
    return "On";
  },
  "Security headers are set": async () => {
    const { headers } = await get(SITE);
    expect(headers.get("content-security-policy") && headers.get("x-content-type-options"), "a security header is missing");
    return "On";
  },
  "Support email can receive mail": async () => {
    const [mx, txt] = await Promise.all([dnsRecords("MX"), dnsRecords("TXT")]);
    expect(mx.some((r) => r.includes("mx.cloudflare.net")), "mail records are missing");
    expect(txt.some((r) => r.includes("v=spf1")), "the SPF record is missing");
    return "Mail records are in place";
  },
};

async function collectSite() {
  return Promise.all(
    Object.entries(CHECKS).map(async ([name, check]) => {
      try {
        return { name, ok: true, detail: await check() };
      } catch (error) {
        return { name, ok: false, detail: error.message };
      }
    }),
  );
}

// ---------- MCP Registry ----------

async function collectRegistry() {
  const { servers } = await getJson(`https://registry.modelcontextprotocol.io/v0.1/servers?search=${encodeURIComponent(REGISTRY_NAME)}`);
  const listings = servers.map((s) => ({ ...s.server, ...s._meta["io.modelcontextprotocol.registry/official"] }));
  const latest = listings.find((s) => s.name === REGISTRY_NAME && s.isLatest);
  return latest
    ? { listed: true, version: latest.version, status: latest.status, publishedAt: latest.publishedAt }
    : { listed: false };
}

// ---------- Skills library ----------

// Compares the original library today with the version the site's guides came
// from. Nothing is copied: changes need a review first, because guide text goes
// straight into other people's AI apps.
async function collectLibrary() {
  const headers = { accept: "application/vnd.github+json" };
  const guidesAt = async (ref) => {
    const { tree, truncated } = await getJson(`https://api.github.com/repos/${LIBRARY}/git/trees/${ref}?recursive=1`, { headers });
    if (truncated) throw new Error("GitHub sent an incomplete file list");
    return new Map(tree.filter((f) => /^skills\/[^/]+\/SKILL\.md$/.test(f.path)).map((f) => [f.path.split("/")[1], f.sha]));
  };
  const [ours, latest, [commit]] = await Promise.all([
    guidesAt(COMMIT),
    guidesAt("main"),
    getJson(`https://api.github.com/repos/${LIBRARY}/commits?per_page=1&path=skills`, { headers }),
  ]);
  const local = new Set(readdirSync(join(ROOT, "public", "skills")));
  const missing = [...ours.keys()].filter((n) => !local.has(n));
  if (missing.length) throw new Error(`guides missing from this project: ${missing.join(", ")}`);
  return {
    total: local.size,
    added: [...latest.keys()].filter((n) => !ours.has(n)),
    changed: [...latest.keys()].filter((n) => ours.has(n) && ours.get(n) !== latest.get(n)),
    removed: [...ours.keys()].filter((n) => !latest.has(n)),
    lastGuideChange: commit?.commit.committer.date ?? null,
  };
}

// ---------- Deployments ----------

async function collectDeployments() {
  const wrangler = join(ROOT, "node_modules", "wrangler", "bin", "wrangler.js");
  const { stdout } = await promisify(execFile)(process.execPath, [wrangler, "deployments", "list", "--json"], {
    cwd: ROOT,
    timeout: 60_000,
  });
  return JSON.parse(stdout)
    .map((d) => ({ at: d.created_on, version: d.versions[0].version_id }))
    .sort((a, b) => b.at.localeCompare(a.at))
    .slice(0, 5);
}

// ---------- Traffic ----------

const dayString = (offset) => new Date(Date.now() - offset * 86_400_000).toISOString().slice(0, 10);

async function graphql(token, query, variables) {
  const { data, errors } = await getJson("https://api.cloudflare.com/client/v4/graphql", {
    method: "POST",
    headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
    body: JSON.stringify({ query, variables }),
  });
  if (errors?.length) throw new Error(errors[0].message);
  return data.viewer;
}

const TRAFFIC_QUERY = `query ($zone: string!, $account: string!, $start: Time!, $end: Time!, $me: string!) {
  viewer {
    zones(filter: { zoneTag: $zone }) {
      visitors: httpRequestsAdaptiveGroups(limit: 1, filter: { datetime_geq: $start, datetime_lt: $end, clientIP_neq: $me, requestSource: "eyeball" }) { count }
      mcp: httpRequestsAdaptiveGroups(limit: 1, filter: { datetime_geq: $start, datetime_lt: $end, clientIP_neq: $me, requestSource: "eyeball", clientRequestPath: "/mcp" }) { count }
      paths: httpRequestsAdaptiveGroups(limit: 10, orderBy: [count_DESC], filter: { datetime_geq: $start, datetime_lt: $end, clientIP_neq: $me, requestSource: "eyeball" }) { count dimensions { name: clientRequestPath } }
      countries: httpRequestsAdaptiveGroups(limit: 10, orderBy: [count_DESC], filter: { datetime_geq: $start, datetime_lt: $end, clientIP_neq: $me, requestSource: "eyeball" }) { count dimensions { name: clientCountryName } }
    }
    accounts(filter: { accountTag: $account }) {
      worker: workersInvocationsAdaptive(limit: 1, filter: { datetime_geq: $start, datetime_lt: $end, scriptName: "security-skills-mcp" }) { sum { requests errors } }
    }
  }
}`;

async function collectTraffic(history) {
  const token = (process.env.CLOUDFLARE_ANALYTICS_TOKEN ?? (existsSync(TOKEN_FILE) ? readFileSync(TOKEN_FILE, "utf8") : "")).trim();
  if (!token) return { connected: false, tokenFile: TOKEN_FILE };

  // This computer's own address is used to leave its requests out. It isn't saved.
  const me = (await (await get(`${SITE}/cdn-cgi/trace`)).text()).match(/^ip=(.+)$/m)[1];
  const query = async (start, end) => {
    const { zones, accounts } = await graphql(token, TRAFFIC_QUERY, { zone: ZONE, account: ACCOUNT, start, end, me });
    const named = (rows) => rows.map((r) => ({ name: r.dimensions.name, count: r.count }));
    return {
      visitors: zones[0].visitors[0]?.count ?? 0,
      mcp: zones[0].mcp[0]?.count ?? 0,
      worker: accounts[0].worker[0]?.sum.requests ?? 0,
      errors: accounts[0].worker[0]?.sum.errors ?? 0,
      paths: named(zones[0].paths),
      countries: named(zones[0].countries),
    };
  };

  // Finished days never change, so only fetch today, yesterday and any gaps.
  for (let offset = BACKFILL_DAYS - 1; offset >= 0; offset--) {
    const day = dayString(offset);
    if (offset > 1 && history[day]) continue;
    const end = offset === 0 ? new Date().toISOString() : `${dayString(offset - 1)}T00:00:00Z`;
    const { visitors, mcp, worker, errors } = await query(`${day}T00:00:00Z`, end);
    history[day] = { visitors, mcp, worker, errors };
  }
  const now = Date.now();
  const last24h = await query(new Date(now - 86_400_000 + 60_000).toISOString(), new Date(now).toISOString());
  return { connected: true, last24h, today: history[dayString(0)], dailyLimit: DAILY_LIMIT };
}

// ---------- What needs attention ----------

const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;

export function findAttention({ site, registry, library, deployments, traffic }) {
  const items = [];
  const add = (level, title, action) => items.push({ level, title, action });

  for (const [label, section] of Object.entries({ registry, "skills library": library, deployments, traffic })) {
    if (section.error) add("warning", `Couldn't check the ${label}`, section.error);
  }
  for (const check of site.filter((c) => !c.ok)) add("critical", `Failed: ${check.name}`, check.detail);

  if (registry.listed === false) add("critical", "Your server isn't in the MCP Registry", "Run: node scripts/registry.mjs publish");
  if (registry.listed && registry.status !== "active") add("critical", `Your registry listing is marked ${registry.status}`, "Check the listing in the MCP Registry.");
  if (registry.listed && registry.version !== SERVER_INFO.version) {
    add("warning", `The registry lists ${registry.version}, but this project is ${SERVER_INFO.version}`, "Deploy, then run: node scripts/registry.mjs publish");
  }

  if (!library.error) {
    const changes = [
      library.added.length && plural(library.added.length, "new guide"),
      library.changed.length && plural(library.changed.length, "changed guide"),
      library.removed.length && plural(library.removed.length, "removed guide"),
    ].filter(Boolean);
    if (changes.length) add("warning", `The library has ${changes.join(", ")}`, "Review them before adding them to your site.");
  }

  if (traffic.connected) {
    if (traffic.today.worker >= DAILY_LIMIT / 2) {
      add(traffic.today.worker >= DAILY_LIMIT * 0.8 ? "critical" : "warning",
        "You've used over half of today's free requests",
        "Consider turning on the saved rate limit in Cloudflare, under Security, Security rules.");
    }
    if (traffic.last24h.errors > 0) add("warning", `${plural(traffic.last24h.errors, "server error")} in the last 24 hours`, "Check the Worker's logs in Cloudflare.");
  }
  return items;
}

// ---------- Run ----------

export async function collect() {
  mkdirSync(OUT, { recursive: true });
  const historyFile = join(OUT, "history.json");
  const history = existsSync(historyFile) ? JSON.parse(readFileSync(historyFile, "utf8")) : {};

  // One source failing must not hide the others.
  const safely = (work) => work.catch((error) => ({ error: error.message }));
  const [site, registry, library, deployments, traffic] = await Promise.all([
    collectSite(),
    safely(collectRegistry()),
    safely(collectLibrary()),
    safely(collectDeployments()),
    safely(collectTraffic(history)),
  ]);

  const data = { collectedAt: new Date().toISOString(), version: SERVER_INFO.version, site, registry, library, deployments, traffic };
  data.attention = findAttention(data);
  data.history = history;

  writeFileSync(historyFile, JSON.stringify(history, null, 2));
  writeFileSync(join(OUT, "latest.json"), JSON.stringify(data, null, 2));
  writeFileSync(join(OUT, "index.html"), render(data));

  return data;
}

async function main() {
  const data = await collect();
  for (const item of data.attention) console.log(`[${item.level}] ${item.title}. ${item.action}`);
  console.log(`${plural(data.attention.length, "thing")} to look at. Dashboard: ${join(OUT, "index.html")}`);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) await main();

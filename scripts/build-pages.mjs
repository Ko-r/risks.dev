// Generates the website's HTML, llms.txt, sitemap, security.txt and the agent
// skills index into public/.
// Skill and subject counts come from src/skills-index.json.
//
// Usage: npm run build:pages
import { createHash } from "node:crypto";
import { readFile, writeFile, mkdir, rm } from "node:fs/promises";
import { SEARCH_HINTS } from "../src/agent-search.js";
import { listSubdomains } from "../src/router.js";
import { SOURCE } from "../src/mcp.js";
import { DEFENSE_PATH, defenseIndex } from "../src/defense.js";
import { buildWiki } from "./build-wiki.mjs";
import { fixGuides } from "./fix-guides.mjs";

const ORIGIN = "https://risks.dev";
const EMAIL = "support@risks.dev";
const UPDATED = "2026-12-18";
const UPDATED_TEXT = "December 18, 2026";

const root = new URL("../", import.meta.url);
const corrected = await fixGuides(root);
if (corrected) console.log(`corrected ${corrected} guides`);
const index = JSON.parse(await readFile(new URL("src/skills-index.json", root), "utf8"));
const subjects = listSubdomains(index);

const ACRONYMS = { ai: "AI", api: "API", ot: "OT", ics: "ICS", soc: "SOC", devsecops: "DevSecOps" };
const LABELS = { "ot-ics-security": "OT and ICS security" };
const label = (slug) => {
  if (LABELS[slug]) return LABELS[slug];
  const s = slug.split("-").map((w) => ACRONYMS[w] || w).join(" ");
  return s[0].toUpperCase() + s.slice(1);
};
const ESCAPES = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" };
const esc = (s) => s.replace(/[&<>"]/g, (c) => ESCAPES[c]);

function page({ path, title, description, main, scripts = [] }) {
  const link = (href, text) => `<a href="${href}"${href === path ? ' aria-current="page"' : ""}>${text}</a>`;
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)}</title>
<meta name="description" content="${esc(description)}">
<link rel="canonical" href="${ORIGIN}${path}">
<meta property="og:title" content="${esc(title)}">
<meta property="og:description" content="${esc(description)}">
<meta property="og:url" content="${ORIGIN}${path}">
<meta property="og:type" content="website">
${Object.entries(SEARCH_HINTS).map(([k, v]) => `<meta name="agent:${k}" content="${esc(v)}">`).join("\n")}
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/site.css">
${["/webmcp.js", ...scripts].map((src) => `<script src="${src}" defer></script>\n`).join("")}</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<header class="top wrap">
  <a class="brand" href="/"><img src="/favicon.svg" alt="" width="28" height="28">risks.dev</a>
  <nav aria-label="Main">${link("/#connect", "Connect")}${link("/wiki", "Wiki")}${link("/support", "Support")}</nav>
</header>
<main id="main">
${main}
</main>
<footer>
  <div class="wrap">
    <p>Skill guides: <a href="${SOURCE.url}">${SOURCE.name}</a> by ${SOURCE.author}, used under the <a href="/LICENSE.txt">Apache 2.0 license</a>. risks.dev is an independent project and isn't affiliated with Anthropic.</p>
    <nav aria-label="Footer">${link("/support", "Support")}${link("/privacy", "Privacy")}${link("/llms.txt", "llms.txt")}</nav>
  </div>
</footer>
</body>
</html>
`;
}

const code = (text) =>
  `<div class="code"><pre><code>${esc(text)}</code></pre><button type="button" class="copy" hidden>Copy</button></div>`;
const json = (value) => code(JSON.stringify(value, null, 2));

const big = subjects.filter((s) => s.count >= 10);
const small = subjects.filter((s) => s.count < 10);
const most = big[0].count;
const subjectButton = ({ subdomain, count }) => {
  const heat = Math.ceil((count / most) * 4);
  const name = esc(label(subdomain));
  return `<li><button type="button" class="heat${heat}" data-subject="${subdomain}" data-label="${name}" data-count="${count}"><span>${name}</span><b>${count}</b></button></li>`;
};

const home = page({
  path: "/",
  title: "risks.dev: security guides for your AI app",
  description: `A free MCP server that lets your AI app search and read ${index.total} step-by-step security guides. No account needed.`,
  scripts: ["/site.js"],
  main: `<section class="hero">
  <div class="wrap">
    <h1>Security guides your AI app can look up</h1>
    <p class="lead">Connect risks.dev to Claude, Cursor or any app that supports MCP. It can then search ${index.total} step-by-step security guides and read the ones that fit your task. Free, with no account.</p>
    <div class="address">
      <span>Server address</span>
      ${code(`${ORIGIN}/mcp`)}
    </div>
  </div>
</section>

<section class="wrap" id="try">
  <h2>Try a search</h2>
  <p>This box uses the same search your AI app will.</p>
  <form id="search" role="search">
    <label for="q">What are you trying to do?</label>
    <div class="row"><input id="q" name="q" type="search" autocomplete="off" placeholder="review an IAM policy"><button type="submit">Search guides</button></div>
  </form>
  <noscript><p>The search box needs JavaScript. The server itself doesn't.</p></noscript>
  <p id="status" role="status"></p>
  <ol id="results"></ol>
</section>

<section class="wrap" id="connect">
  <h2>Connect your app</h2>
  <div class="apps">
    <div><h3>Claude</h3><p>Open Settings, then Connectors, and choose to add a custom connector. Paste this address:</p>${code(`${ORIGIN}/mcp`)}</div>
    <div><h3>Claude Code</h3><p>Run this in your terminal:</p>${code(`claude mcp add --transport http security-skills ${ORIGIN}/mcp`)}</div>
    <div><h3>Cursor</h3><p>Add this to <code>~/.cursor/mcp.json</code>:</p>${json({ mcpServers: { "security-skills": { url: `${ORIGIN}/mcp` } } })}</div>
    <div><h3>VS Code</h3><p>Add this to <code>.vscode/mcp.json</code> in your project:</p>${json({ servers: { "security-skills": { type: "http", url: `${ORIGIN}/mcp` } } })}</div>
  </div>
  <p>Using something else? Any app that supports MCP over Streamable HTTP works with the same address.</p>
  <p>Don't need the attack-testing guides? Use the <a href="/defense">defensive library</a> instead.</p>
  <h3>Then ask for what you need</h3>
  <ul class="asks">
    <li>Find a guide for investigating a suspicious Kubernetes audit log.</li>
    <li>How should I prepare for a CMMC Level 2 assessment?</li>
    <li>Which guides cover MITRE technique T1555?</li>
  </ul>
</section>

<section class="wrap" id="subjects">
  <h2>${index.total} guides by subject</h2>
  <p>Stronger color means more guides. Choose a subject to see what's in it, or <a href="/wiki">browse the wiki</a> to read any guide on this site.</p>
  <ul class="grid">${big.map(subjectButton).join("\n")}</ul>
  <details><summary>${small.length} smaller subjects</summary><ul class="grid">${small.map(subjectButton).join("\n")}</ul></details>
</section>

<section class="wrap" id="limits">
  <h2>What it does and doesn't do</h2>
  <dl>
    <div><dt>It only hands out guides</dt><dd>risks.dev never scans or connects to your systems. Your AI app reads a guide, and you decide what to run.</dd></div>
    <div><dt>Use it only where you have permission</dt><dd>Some guides cover attack techniques, for testing and defense. Use them on systems you own or have written permission to test.</dd></div>
    <div><dt>Check before you act</dt><dd>The guides come from an open-source library and can be wrong or out of date. Review commands before running them.</dd></div>
  </dl>
</section>`,
});

const privacy = page({
  path: "/privacy",
  title: "Privacy at risks.dev",
  description: "What risks.dev collects, why, and how long it's kept.",
  main: `<article class="wrap prose">
<h1>Privacy</h1>
<p>Last updated ${UPDATED_TEXT}. This covers the risks.dev website and the MCP servers at <code>${ORIGIN}/mcp</code> and <code>${ORIGIN}${DEFENSE_PATH}</code>.</p>
<h2>The short version</h2>
<p>There are no accounts, ads or trackers. Searches from this website or a connected app are used to find guides and aren't saved. Searches sent to our public search address can appear in Cloudflare's request records.</p>
<h2>What we receive</h2>
<ul>
<li><strong>Searches and guide names.</strong> When you or your AI app search or open a guide, that text is sent to our server to answer the request. Our code doesn't store it or write it to logs. Please don't include passwords, customer data or other secrets in a search.</li>
<li><strong>Searches in a web address.</strong> AI apps can also search at <code>${ORIGIN}/.well-known/search?q=...</code>. Those search words are part of the address requested, so they're included in the technical details below. Opening a guide's own address works the same way.</li>
<li><strong>Technical request details.</strong> Our hosting provider, Cloudflare, records details such as the time, the address requested, your IP address, approximate location and browser or app type.</li>
</ul>
<h2>Why, and for how long</h2>
<p>We use technical details to keep the service running, fix problems and stop abuse. Our server's logs are kept for up to 7 days. Cloudflare's own request records, which can include IP addresses and the addresses requested, are kept for at least 31 days. We also keep daily traffic totals, which don't identify anyone.</p>
<h2>Who else is involved</h2>
<p>Cloudflare hosts the service and processes this data for us under its <a href="https://www.cloudflare.com/privacypolicy/">privacy policy</a>. We don't sell data or share it for advertising. We may disclose it if the law requires.</p>
<p>The AI app you connect has its own privacy policy, which covers your conversations with it.</p>
<h2>Cookies</h2>
<p>We don't set any cookies. Cloudflare may set one if it needs to tell people from bots.</p>
<h2>Questions or requests</h2>
<p>Email <a href="mailto:${EMAIL}">${EMAIL}</a>. If this policy changes, we'll update this page and the date at the top.</p>
</article>`,
});

const defense = page({
  path: "/defense",
  title: "Defensive security guides for Claude | risks.dev",
  description: `A free, read-only MCP server with ${defenseIndex.total} guides for protecting systems and responding to incidents.`,
  main: `<article class="wrap prose">
<h1>Defensive security guides</h1>
<p>This MCP server gives your AI app ${defenseIndex.total} step-by-step guides for protecting systems, spotting attacks and responding to incidents. It's free, read-only and needs no account.</p>
<h2>Connect</h2>
<p>In Claude, open Settings, then Connectors, and choose to add a custom connector. Paste this address:</p>
${code(`${ORIGIN}${DEFENSE_PATH}`)}
<p>For Claude Code, run this in your terminal:</p>
${code(`claude mcp add --transport http security-guides-defense ${ORIGIN}${DEFENSE_PATH}`)}
<h2>Try asking</h2>
<ul>
<li>Find a guide for investigating suspicious Kubernetes audit logs.</li>
<li>How should I prepare for a CMMC Level 2 assessment?</li>
<li>Find a guide for hardening our Docker containers.</li>
<li>Walk me through responding to a ransomware incident.</li>
</ul>
<h2>What it can do</h2>
<ul>
<li><strong>Search security skills</strong> finds guides that match a task.</li>
<li><strong>Read a security skill</strong> returns one guide in full.</li>
<li><strong>List security subdomains</strong> shows the subjects and how many guides each has.</li>
</ul>
<p>It only returns text. It never scans, connects to or changes your systems.</p>
<h2>What's left out</h2>
<p>This version leaves out the guides in the <a href="/">full risks.dev library</a> that teach attack or penetration testing techniques. Guides here may still describe how an attack works, so you can recognize and stop it.</p>
<p>The guides come from an open-source library and can be wrong or out of date. Review commands before running them.</p>
<h2>Help</h2>
<p>See <a href="/support">Support</a> for common problems, or email <a href="mailto:${EMAIL}">${EMAIL}</a>. Our <a href="/privacy">privacy page</a> explains what we receive.</p>
</article>`,
});

const support = page({
  path: "/support",
  title: "Support for risks.dev",
  description: "Fix connection problems with the risks.dev MCP server, or get in touch.",
  main: `<article class="wrap prose">
<h1>Support</h1>
<p>Email <a href="mailto:${EMAIL}">${EMAIL}</a>. Include the app you're using and any error message, but no passwords or private data.</p>
<h2>Common problems</h2>
<h3>Opening the server address in a browser shows an error</h3>
<p>That's expected. <code>${ORIGIN}/mcp</code> is for AI apps, not browsers. Add it to your app using the <a href="/#connect">connection steps</a>.</p>
<h3>My app can't connect</h3>
<p>Check that the address is exactly <code>${ORIGIN}/mcp</code>, or <code>${ORIGIN}${DEFENSE_PATH}</code> for the <a href="/defense">defensive library</a>, starting with <code>https</code>. If your app asks for a connection type, choose HTTP or Streamable HTTP, not SSE or stdio. No sign-in or key is needed.</p>
<h3>My app is connected but doesn't use the guides</h3>
<p>Ask for them directly, such as "Search security-skills for phishing triage." Some apps also make you turn on a connector for each chat.</p>
<h3>A search finds nothing useful</h3>
<p>Use a few specific words, such as a tool, a system or a MITRE technique ID. Each search returns 25 guides at most.</p>
<h2>Report a security problem</h2>
<p>Email <a href="mailto:${EMAIL}">${EMAIL}</a> with "Security" in the subject. Please give us a chance to fix it before sharing it publicly.</p>
<h2>Report a mistake in a guide</h2>
<p>The guides come from the open-source <a href="${SOURCE.url}">${SOURCE.name}</a> library, so that's the best place to report errors in them.</p>
</article>`,
});

const notFound = page({
  path: "/404",
  title: "Page not found | risks.dev",
  description: "This page doesn't exist.",
  main: `<article class="wrap prose"><h1>Page not found</h1><p>There's nothing at this address. Go to the <a href="/">homepage</a> to search the guides or connect your app.</p></article>`,
}).replace(/<link rel="canonical".*\n/, '<meta name="robots" content="noindex">\n');

const llms = `# risks.dev

> A free, read-only MCP server with ${index.total} step-by-step security guides. No account needed.

- MCP endpoint (Streamable HTTP, POST): ${ORIGIN}/mcp
- Defensive guides only (${defenseIndex.total} guides; leaves out those that teach attacks): ${ORIGIN}${DEFENSE_PATH}
- Server card: ${ORIGIN}/mcp/server-card
- MCP versions: 2026-07-28 and 2025-06-18
- Authentication: none (${ORIGIN}/auth.md)
- A2A agent card, for agent-to-agent apps: ${ORIGIN}/.well-known/agent-card.json
- Search without MCP (returns Markdown): ${ORIGIN}/.well-known/search?q={query}
- Index of every guide (JSON): ${ORIGIN}/.well-known/agent-skills/index.json

## Tools

- search_skills(query, subdomain?, limit?): ranked list of matching guides, 25 at most
- get_skill(name): full text of one guide
- list_subdomains(): subjects with guide counts

The server only returns text. It doesn't scan or connect to any system. Some guides cover attack techniques and are for systems you own or are authorized to test.

## Subjects

${subjects.map((s) => `- ${s.subdomain}: ${s.count}`).join("\n")}

## Pages

- [Home and setup](${ORIGIN}/)
- [Wiki: every guide, subject and tool](${ORIGIN}/wiki)
- [Defensive library](${ORIGIN}/defense)
- [Support](${ORIGIN}/support)
- [Privacy](${ORIGIN}/privacy)
- [License](${ORIGIN}/LICENSE.txt)

## Source

Guides: [${SOURCE.name}](${SOURCE.url}) by ${SOURCE.author}, ${SOURCE.license}.
`;

const wiki = await buildWiki({
  root, index, subjects, page, label, esc, source: SOURCE,
  approved: new Set(defenseIndex.skills.map((s) => s.name)),
});

const sitemap = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${["/", "/defense", "/support", "/privacy", ...wiki.paths].map((p) => `  <url><loc>${ORIGIN}${p}</loc><lastmod>${UPDATED}</lastmod></url>`).join("\n")}
</urlset>
`;

const security = `Contact: mailto:${EMAIL}
Expires: 2027-12-01T00:00:00Z
Preferred-Languages: en
Canonical: ${ORIGIN}/.well-known/security.txt
Policy: ${ORIGIN}/support
`;

// Agent Skills Discovery index: lists every guide so AI apps can load them
// without MCP. The digest must match the bytes served at each url.
// https://github.com/cloudflare/agent-skills-discovery-rfc
const agentSkills = {
  $schema: "https://schemas.agentskills.io/discovery/0.2.0/schema.json",
  source: { ...SOURCE, licenseText: "/LICENSE.txt" },
  skills: await Promise.all(
    index.skills.map(async ({ name, description }) => {
      const url = `/skills/${name}/SKILL.md`;
      const bytes = await readFile(new URL(`public${url}`, root));
      return { name, type: "skill-md", description, url, digest: `sha256:${createHash("sha256").update(bytes).digest("hex")}` };
    }),
  ),
};

const files = {
  ".well-known/agent-skills/index.json": JSON.stringify(agentSkills),
  "index.html": home,
  "privacy.html": privacy,
  "support.html": support,
  "defense.html": defense,
  "404.html": notFound,
  "llms.txt": llms,
  ...wiki.files,
  "sitemap.xml": sitemap,
  ".well-known/security.txt": security,
};
await rm(new URL("public/wiki/", root), { recursive: true, force: true }); // drop pages of removed guides
for (const dir of [".well-known/agent-skills", "wiki/guides", "wiki/subjects"]) {
  await mkdir(new URL(`public/${dir}/`, root), { recursive: true });
}
for (const [name, body] of Object.entries(files)) await writeFile(new URL(`public/${name}`, root), body);
console.log(`wrote ${Object.keys(files).length} files (${index.total} guides, ${subjects.length} subjects, ${wiki.toolCount} security tools)`);

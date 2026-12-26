// Generates the website's HTML, llms.txt, sitemap, security.txt and the agent
// skills index into public/.
// Skill and subject counts come from src/skills-index.json.
//
// Usage: npm run build:pages
import { createHash } from "node:crypto";
import { readFile, writeFile, mkdir, rm } from "node:fs/promises";
import { SEARCH_HINTS } from "../src/agent-search.js";
import { listSubdomains } from "../src/router.js";
import { handleMessage, SOURCE } from "../src/mcp.js";
import { DEFENSE_PATH, defenseIndex } from "../src/defense.js";
import { buildEntries } from "./build-entries.mjs";
import { buildWiki } from "./build-wiki.mjs";
import { fixGuides } from "./fix-guides.mjs";
import { tidyGuides } from "./tidy-headers.mjs";

const ORIGIN = "https://risks.dev";
const EMAIL = "support@risks.dev";
const CODE = "https://github.com/Ko-r/risks.dev";
const UPDATED = "2026-12-25";
const UPDATED_TEXT = "December 25, 2026";

const root = new URL("../", import.meta.url);
const corrected = await fixGuides(root);
if (corrected) console.log(`corrected ${corrected} guides`);
const tidied = await tidyGuides(root); // after the corrections, which look for the original text
if (tidied) console.log(`tidied ${tidied} guides`);
const index = JSON.parse(await readFile(new URL("src/skills-index.json", root), "utf8"));
const subjects = listSubdomains(index);
const entries = await buildEntries(root, index.skills.map((s) => s.name));

// Other projects we made guides from. All other guides are from SOURCE.
const growth = Object.values(JSON.parse(await readFile(new URL("growth/sources.json", root), "utf8")));
const others = growth.map(({ name, author, url, license, imported }) => ({ name, author, url, license, guides: Object.values(imported).map((g) => g.name) }));
const sourceOf = (guide) => others.find((o) => o.guides.includes(guide)) ?? SOURCE;
const LICENSE_NAMES = { "Apache-2.0": "Apache 2.0", "BSD-3-Clause": "BSD 3-Clause", "CC-BY-4.0": "CC BY 4.0" };
const LICENSE_LINKS = { "Apache-2.0": "/LICENSE.txt", "CC-BY-4.0": "https://creativecommons.org/licenses/by/4.0/" };
const licenseName = (id) => LICENSE_NAMES[id] ?? id;
const licenseLink = (id) => LICENSE_LINKS[id] ?? "#s-license"; // MIT and BSD: in full at the end of the guide

// Taken from the server, so a new tool or prompt can't be left out of the pages.
const ask = async (method) => (await handleMessage({ jsonrpc: "2.0", id: 1, method }, { index })).result;
const { tools } = await ask("tools/list");
const { prompts } = await ask("prompts/list");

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
    <p>Most skill guides are from <a href="${SOURCE.url}">${SOURCE.name}</a> by ${SOURCE.author}, used under the <a href="/LICENSE.txt">Apache 2.0 license</a>. The rest are made from <a href="/support#sources">other open projects</a>. risks.dev is an independent project and isn't affiliated with Anthropic or any of them.</p>
    <nav aria-label="Footer">${link("/support", "Support")}${link("/privacy", "Privacy")}${link("/llms.txt", "llms.txt")}${link(CODE, "Source code")}</nav>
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
    <div><dt>Check before you act</dt><dd>The guides come from open-source projects and can be wrong or out of date. Review commands before running them.</dd></div>
  </dl>
</section>`,
});

const privacy = page({
  path: "/privacy",
  title: "Privacy at risks.dev",
  description: "What risks.dev collects, why, and how long it's kept.",
  main: `<article class="wrap prose">
<h1>Privacy</h1>
<p>Last updated ${UPDATED_TEXT}. This covers the risks.dev website, the MCP servers at <code>${ORIGIN}/mcp</code> and <code>${ORIGIN}${DEFENSE_PATH}</code>, and the address for AI agents at <code>${ORIGIN}/a2a</code>.</p>
<h2>The short version</h2>
<p>There are no accounts, ads or trackers. Searches from this website or a connected app are used to find guides and aren't saved. Searches sent to our public search address can appear in Cloudflare's request records.</p>
<h2>What we receive</h2>
<ul>
<li><strong>Searches, guide names and prompt topics.</strong> When you or your AI app search, open a guide or fill in a ready-made prompt, that text is sent to our server to answer the request. Our code doesn't store it or write it to logs. Please don't include passwords, customer data or other secrets.</li>
<li><strong>Searches in a web address.</strong> AI apps can also search at <code>${ORIGIN}/.well-known/search?q=...</code>. Those search words are part of the address requested, so they're included in the technical details below. Opening a guide's own address works the same way.</li>
<li><strong>Technical request details.</strong> Our hosting provider, Cloudflare, records details such as the time, the address requested, your IP address, approximate location and browser or app type.</li>
</ul>
<h2>Why, and for how long</h2>
<p>We use technical details to keep the service running, fix problems and stop abuse. Our server's logs are kept for up to 7 days. Cloudflare keeps its own request records, which can include IP addresses and the addresses requested, for at least 31 days. Cloudflare decides when to delete those, and we don't keep a copy. We do keep daily traffic totals, which don't identify anyone.</p>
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
<li><strong>Find guides</strong> by task, tool, topic or MITRE technique, or find ones like a guide you have.</li>
<li><strong>Read a guide</strong> in full.</li>
<li><strong>See what's covered</strong>, by subject, tag or technique.</li>
<li><strong>Start from a ready-made prompt</strong>, such as "${prompts[0].title}", in apps that support them.</li>
</ul>
<p>It only returns text. It never scans, connects to or changes your systems. The <a href="/wiki/mcp-tools">tools and prompts</a> page has every one, with examples.</p>
<h2>What's left out</h2>
<p>Guides that are mainly about attacking or penetration testing are left out. They're only in the <a href="/">full risks.dev library</a>. Guides here may still describe how an attack works, so you can recognize and stop it, and some include a test to run on your own systems.</p>
<p>The guides come from open-source projects and can be wrong or out of date. Review commands before running them.</p>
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
<p>That's expected. The address is for AI apps, not browsers. Add it to your app using the steps for the <a href="/defense">defensive library</a> or the <a href="/#connect">full library</a>.</p>
<h3>My app can't connect</h3>
<p>Check that the address is exactly right, starting with <code>https</code>:</p>
<ul>
<li><code>${ORIGIN}${DEFENSE_PATH}</code> for the <a href="/defense">defensive library</a>, which the Claude connector uses</li>
<li><code>${ORIGIN}/mcp</code> for the full library</li>
</ul>
<p>If your app asks for a connection type, choose HTTP or Streamable HTTP, not SSE or stdio. No sign-in or key is needed.</p>
<h3>My app is connected but doesn't use the guides</h3>
<p>Ask for them directly, such as "Search risks.dev for a guide on phishing." Some apps also make you turn on a connector for each chat.</p>
<h3>A search finds nothing useful</h3>
<p>Use a few specific words, such as a tool, a system or a MITRE technique ID. Each search returns 25 guides at most.</p>
<h2>Report a security problem</h2>
<p>Email <a href="mailto:${EMAIL}">${EMAIL}</a> with "Security" in the subject. Please give us a chance to fix it before sharing it publicly.</p>
<h2>Report a mistake in a guide</h2>
<p>Email <a href="mailto:${EMAIL}">${EMAIL}</a> with the guide's name and what's wrong, or <a href="${CODE}/issues/new/choose">open an issue on GitHub</a>. We correct our copy and say so at the top of the guide. If the mistake is also in the <a href="${SOURCE.url}">original library</a>, you can report it there too.</p>
<h2 id="sources">Where the guides come from</h2>
<p>Most are from <a href="${SOURCE.url}">${SOURCE.name}</a> by ${SOURCE.author}, ${licenseName(SOURCE.license)}, and we've corrected some of them. We made ${others.flatMap((o) => o.guides).length} more from these projects:</p>
<ul>
${others.map((o) => `<li><a href="${o.url}">${esc(o.name)}</a> by ${esc(o.author)}, ${licenseName(o.license)}: ${o.guides.length} ${o.guides.length === 1 ? "guide" : "guides"}</li>`).join("\n")}
</ul>
<p>Each guide names its author and license, and links to what it was made from. None of these projects or companies checked or approved our guides.</p>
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
- Defensive guides only (${defenseIndex.total} guides; leaves out those mainly about attacking or penetration testing): ${ORIGIN}${DEFENSE_PATH}
- Server card: ${ORIGIN}/mcp/server-card
- MCP versions: 2026-07-28 and 2025-06-18
- Authentication: none (${ORIGIN}/auth.md)
- A2A agent card, for agent-to-agent apps: ${ORIGIN}/.well-known/agent-card.json
- Search without MCP (returns Markdown): ${ORIGIN}/.well-known/search?q={query}
- Index of every guide (JSON): ${ORIGIN}/.well-known/agent-skills/index.json
- Source code: ${CODE}

## Tools

${tools.map(({ name, title, inputSchema }) => `- ${name}(${Object.keys(inputSchema.properties).map((p) => (inputSchema.required?.includes(p) ? p : `${p}?`)).join(", ")}): ${title[0].toLowerCase()}${title.slice(1)}`).join("\n")}

## Prompts

${prompts.map((p) => `- ${p.name}: ${p.description}`).join("\n")}

## Resources

- skill://{name}/SKILL.md: any guide by its exact name, also as a skill for apps that support the MCP Skills extension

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
${others.map((o) => `\nMade from [${o.name}](${o.url}) by ${o.author}, ${o.license}: ${o.guides.join(", ")}.\n`).join("")}`;

const wiki = await buildWiki({
  root, index, subjects, page, label, esc, source: SOURCE, sourceOf, licenseName, licenseLink,
  // Our own imports are about finding attacks, so they never get the "authorized testing" label.
  defensive: new Set([...defenseIndex.skills.map((s) => s.name), ...others.flatMap((o) => o.guides)]),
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
  otherSources: others,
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
// OneDrive or a virus scanner can have a file open for a moment, and Windows then refuses
// to change it. Wait and try again, so the build never stops with half of the pages gone.
async function patiently(step, tries = 40) {
  try {
    return await step();
  } catch (error) {
    if (!tries || !["UNKNOWN", "EBUSY", "EPERM", "EACCES", "ENOTEMPTY"].includes(error.code)) throw error;
    await new Promise((done) => setTimeout(done, 250));
    return patiently(step, tries - 1);
  }
}
await patiently(() => rm(new URL("public/wiki/", root), { recursive: true, force: true })); // drop pages of removed guides
for (const dir of [".well-known/agent-skills", "wiki/guides", "wiki/subjects"]) {
  await patiently(() => mkdir(new URL(`public/${dir}/`, root), { recursive: true }));
}
for (const [name, body] of Object.entries(files)) await patiently(() => writeFile(new URL(`public/${name}`, root), body));
console.log(`wrote ${Object.keys(files).length} files (${index.total} guides, ${subjects.length} subjects, ${wiki.toolCount} security tools)`);

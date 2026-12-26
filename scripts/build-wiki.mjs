// Builds the wiki: a page for every guide and subject, the MCP tool reference,
// and an A-Z of the security tools the guides use. Called by build-pages.mjs.
import { readFile } from "node:fs/promises";
import { Marked } from "marked";
import { handleMessage } from "../src/mcp.js";
import { relatedSkills } from "../src/router.js";
import { COMMIT, HELPERS } from "./fix-guides.mjs";

const slugify = (s) => s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
const byTitle = (a, b) => a.title.localeCompare(b.title, "en", { sensitivity: "base" });
const HEADER_CELLS = new Set(["tool", "tools", "tool / resource", "tool/resource", "resource", "system", "component", "category", "platform", "name", "tool name", "technology"]);

// Microsoft Defender wrongly quarantines this subject's page (checked: it is a
// plain list of links), so its links open the filtered guide list instead.
const NO_PAGE = new Set(["ransomware-defense"]);

export async function buildWiki({ root, index, subjects, defensive, page, label, esc, source, sourceOf, licenseName }) {
  const files = {};
  const guideUrl = (name) => `/wiki/guides/${name}`;
  const subjectUrl = (slug) => (NO_PAGE.has(slug) ? `/wiki/guides?filter=${slug}` : `/wiki/subjects/${slug}`);
  const subjectPages = subjects.filter((s) => !NO_PAGE.has(s.subdomain));
  const guideNames = new Set(index.skills.map((s) => s.name));

  // Read every guide.
  const guides = await Promise.all(
    index.skills.map(async (s) => {
      const raw = await readFile(new URL(`public/skills/${s.name}/SKILL.md`, root), "utf8");
      const body = raw.replace(/^\uFEFF/, "").replace(/\r/g, "").replace(/^---\n[^]*?\n---\n+/, "");
      const heading = body.match(/^# (.+)\n/);
      const title = heading ? heading[1].replace(/[`*]/g, "").trim() : s.name.replaceAll("-", " ");
      return { ...s, title, body: heading ? body.replace(heading[0], "") : body, testing: !defensive.has(s.name), from: sourceOf(s.name) };
    }),
  );
  guides.sort(byTitle);

  // Guide text comes from an outside library: raw HTML is shown as text, only
  // web links are kept, and images are left out.
  const render = (body) => {
    const used = new Map();
    const toc = [];
    const marked = new Marked({
      gfm: true,
      renderer: {
        html: ({ text }) => esc(text),
        image: ({ text }) => esc(text || ""),
        link({ href, tokens }) {
          const inner = this.parser.parseInline(tokens);
          return /^https?:\/\//i.test(href) ? `<a href="${esc(href)}" rel="nofollow noopener">${inner}</a>` : inner;
        },
        codespan: ({ text }) => (guideNames.has(text) ? `<a href="${guideUrl(text)}">${esc(text)}</a>` : `<code>${esc(text)}</code>`),
        code: ({ text }) => `<pre tabindex="0"><code>${esc(text)}</code></pre>\n`,
        heading({ tokens, depth, text }) {
          const base = slugify(text) || "section";
          const n = used.get(base) || 0;
          used.set(base, n + 1);
          const id = `s-${base}${n ? `-${n + 1}` : ""}`;
          const inner = this.parser.parseInline(tokens);
          if (depth <= 2) toc.push(`<li><a href="#${id}">${inner.replace(/<[^>]+>/g, "")}</a></li>`);
          const level = Math.min(Math.max(depth, 2), 6);
          return `<h${level} id="${id}">${inner}</h${level}>\n`;
        },
      },
    });
    const html = marked
      .parse(body)
      .replaceAll("<table>", '<div class="table" tabindex="0"><table>')
      .replaceAll("</table>", "</table></div>")
      .replace(/<(th|td) align="(\w+)">/g, "<$1>");
    return { html, toc };
  };

  const crumbs = (...items) =>
    `<nav class="crumbs" aria-label="Breadcrumb"><a href="/wiki">Wiki</a>${items.map(([href, text]) => ` <span aria-hidden="true">/</span> ${href ? `<a href="${href}">${esc(text)}</a>` : esc(text)}`).join("")}</nav>`;
  const badge = (g) => (g.testing ? ' <span class="badge">Authorized testing</span>' : "");
  const item = (g) => `<li data-find="${esc(`${g.title} ${g.name} ${g.subdomain} ${g.tags.join(" ")}`.toLowerCase())}"><a href="${guideUrl(g.name)}">${esc(g.title)}</a>${badge(g)}</li>`;
  const filterBox = (what) =>
    `<form class="filter" role="search" hidden><label for="filter">Filter ${what}</label><input id="filter" type="search" autocomplete="off"><p id="filter-status" role="status"></p></form>`;
  const short = (s) => (s.length > 155 ? `${s.slice(0, 152).replace(/\s+\S*$/, "")}...` : s);

  // Security tools named in each guide's "Tools" section.
  const tools = new Map();
  const toolsOf = new Map(guides.map((g) => [g.name, []]));
  for (const g of guides) {
    const section = g.body.match(/^## Tools[^\n]*\n([^]*?)(?=^## |$(?![^]))/m)?.[1] ?? "";
    for (const line of section.split("\n")) {
      const found = line.match(/^\s*[-*] +\*\*(.+?)\*\*/) || line.match(/^\|\s*([^|]+?)\s*\|/);
      if (!found) continue;
      const name = found[1].replace(/\[([^\]]+)\]\([^)]*\)/g, "$1").replace(/[`*]/g, "").replace(/[\s:]+$/, "").trim();
      if (!name || /^[-: ]+$/.test(name) || name.length > 70 || HEADER_CELLS.has(name.toLowerCase())) continue;
      const key = name.toLowerCase();
      if (!tools.has(key)) tools.set(key, { title: name, id: "", guides: new Map() });
      const tool = tools.get(key);
      if (tool.guides.has(g.name)) continue;
      tool.guides.set(g.name, g);
      toolsOf.get(g.name).push(tool);
    }
  }
  const toolList = [...tools.values()].sort(byTitle);
  const ids = new Map();
  for (const t of toolList) {
    const base = slugify(t.title) || "tool";
    ids.set(base, (ids.get(base) || 0) + 1);
    t.id = `t-${base}${ids.get(base) > 1 ? `-${ids.get(base)}` : ""}`;
  }

  const byName = new Map(guides.map((g) => [g.name, g]));
  for (const g of guides) {
    const { html, toc } = render(g.body);
    const used = toolsOf.get(g.name);
    const near = relatedSkills(index, g.name).map((o) => byName.get(o.name));
    files[`wiki/guides/${g.name}.html`] = page({
      path: guideUrl(g.name),
      title: `${g.title} | risks.dev`,
      description: short(g.description),
      main: `<article class="wrap prose wiki">
${crumbs(["/wiki/guides", "Guides"], [subjectUrl(g.subdomain), label(g.subdomain)])}
<h1>${esc(g.title)}</h1>
<p class="lead">${esc(g.description)}</p>
${g.testing ? '<p class="notice"><strong>Authorized testing only.</strong> This guide covers attack or security testing techniques. Use it only on systems you own or have written permission to test.</p>\n' : ""}${toc.length > 2 ? `<details class="toc"><summary>On this page</summary><ul>${toc.join("")}</ul></details>\n` : ""}${html}
<h2 id="about-this-guide">About this guide</h2>
<ul>
<li>Subject: <a href="${subjectUrl(g.subdomain)}">${esc(label(g.subdomain))}</a></li>
<li>Name to use with <a href="/wiki/mcp-tools#get_skill">get_skill</a>: <code>${g.name}</code></li>
${g.mitre_attack?.length ? `<li>MITRE ATT&amp;CK: ${g.mitre_attack.map(esc).join(", ")}</li>\n` : ""}${g.nist_csf?.length ? `<li>NIST CSF: ${g.nist_csf.map(esc).join(", ")}</li>\n` : ""}${used.length ? `<li>Tools: ${used.map((t) => `<a href="/wiki/security-tools#${t.id}">${esc(t.title)}</a>`).join(", ")}</li>\n` : ""}${HELPERS.includes(g.name) ? `<li>Helper files this guide mentions: <a href="${source.url}/tree/${COMMIT}/skills/${g.name}" rel="nofollow noopener">in the original library</a>. Read a script before you run it.</li>\n` : ""}<li><a href="/skills/${g.name}/SKILL.md">Markdown file</a></li>
</ul>
<p>${g.from === source ? "From" : "Made from"} <a href="${g.from.url}">${esc(g.from.name)}</a> by ${esc(g.from.author)}, <a href="${g.from.license === "Apache-2.0" ? "/LICENSE.txt" : "#s-license"}">${licenseName(g.from.license)}</a>. It can be wrong or out of date, so review commands before running them.</p>
${near.length ? `<h2 id="related-guides">Related guides</h2>\n<ul>${near.map((o) => `<li><a href="${guideUrl(o.name)}">${esc(o.title)}</a>${badge(o)}</li>`).join("")}</ul>` : ""}
</article>`,
    });
  }

  for (const { subdomain, count } of subjectPages) {
    const own = guides.filter((g) => g.subdomain === subdomain);
    files[`wiki/subjects/${subdomain}.html`] = page({
      path: subjectUrl(subdomain),
      title: `${label(subdomain)} guides | risks.dev`,
      description: `${count} step-by-step ${count === 1 ? "guide" : "guides"} on ${label(subdomain)}.`,
      main: `<article class="wrap prose wiki">
${crumbs(["/wiki#subjects", "Subjects"])}
<h1>${esc(label(subdomain))}</h1>
<p>${count} ${count === 1 ? "guide" : "guides"}.</p>
<ul class="entries">${own.map((g) => `<li><a href="${guideUrl(g.name)}">${esc(g.title)}</a>${badge(g)}<p>${esc(short(g.description))}</p></li>`).join("\n")}</ul>
</article>`,
    });
  }

  files["wiki/guides.html"] = page({
    path: "/wiki/guides",
    title: "All security guides A to Z | risks.dev",
    description: `Every one of the ${guides.length} security guides on risks.dev, in alphabetical order.`,
    scripts: ["/wiki.js"],
    main: `<article class="wrap prose wiki">
${crumbs([null, "Guides"])}
<h1>All ${guides.length} guides</h1>
<p>Guides marked <span class="badge">Authorized testing</span> cover attack or security testing techniques. Use them only where you have permission.</p>
${filterBox("by title, subject or tag")}
<ul class="columns" id="list">${guides.map(item).join("\n")}</ul>
</article>`,
  });

  files["wiki/security-tools.html"] = page({
    path: "/wiki/security-tools",
    title: "Security tools A to Z | risks.dev",
    description: `${toolList.length} tools and services listed in the risks.dev guides, with the guides that use each one.`,
    scripts: ["/wiki.js"],
    main: `<article class="wrap prose wiki">
${crumbs([null, "Security tools"])}
<h1>Security tools</h1>
<p>${toolList.length} tools, services and references named in the guides' own tool lists, with the guides that use each. The same tool can appear under more than one name. These are other people's products: risks.dev doesn't provide, test or endorse them.</p>
${filterBox("by tool name")}
<ul class="entries" id="list">${toolList.map((t) => `<li id="${t.id}" data-find="${esc(t.title.toLowerCase())}"><strong>${esc(t.title)}</strong><p>${[...t.guides.values()].map((g) => `<a href="${guideUrl(g.name)}">${esc(g.title)}</a>`).join(", ")}</p></li>`).join("\n")}</ul>
</article>`,
  });

  // MCP tool reference, taken from the server itself so it can't go stale.
  const ask = async (method, params) =>
    (await handleMessage({ jsonrpc: "2.0", id: 1, method, params }, { index, store: (name) => readFile(new URL(`public/skills/${name}/SKILL.md`, root), "utf8") })).result;
  const examples = {
    search_skills: { query: "phishing triage", limit: 2 },
    get_skill: { name: "analyzing-kubernetes-audit-logs" },
    list_subdomains: {},
    list_tags: { query: "kubernetes", limit: 5 },
    list_techniques: { query: "T1059", limit: 5 },
    related_skills: { name: "analyzing-kubernetes-audit-logs", limit: 2 },
  };
  const { tools: mcpTools } = await ask("tools/list");
  const { prompts } = await ask("prompts/list");
  const reference = [];
  for (const tool of mcpTools) {
    const args = examples[tool.name];
    const text = (await ask("tools/call", { name: tool.name, arguments: args })).content[0].text.replace(/\r/g, "");
    const sample = text.length > 700 ? `${text.slice(0, 700).replace(/\n[^\n]*$/, "")}\n...` : text;
    const inputs = Object.entries(tool.inputSchema.properties);
    reference.push(`<h2 id="${tool.name}">${tool.name}</h2>
<p>${esc(tool.description)}</p>
${inputs.length ? `<div class="table" tabindex="0"><table><thead><tr><th>Input</th><th>Type</th><th>Required</th><th>What it's for</th></tr></thead><tbody>${inputs.map(([name, p]) => `<tr><td><code>${name}</code></td><td>${p.type === "integer" ? "Whole number" : "Text"}</td><td>${tool.inputSchema.required?.includes(name) ? "Yes" : "No"}</td><td>${esc(p.description)}${p.enum ? ` One of: ${p.enum.map((v) => `<code>${v}</code>`).join(", ")}.` : ""}</td></tr>`).join("")}</tbody></table></div>` : "<p>No inputs.</p>"}
<h3>Example input</h3>
<pre tabindex="0"><code>${esc(JSON.stringify(args, null, 2))}</code></pre>
<h3>What comes back</h3>
<pre tabindex="0"><code>${esc(sample)}</code></pre>`);
  }
  files["wiki/mcp-tools.html"] = page({
    path: "/wiki/mcp-tools",
    title: "MCP tools reference | risks.dev",
    description: "The tools, prompts and resources the risks.dev MCP server gives your AI app, with inputs and examples.",
    main: `<article class="wrap prose wiki">
${crumbs([null, "MCP tools"])}
<h1>MCP tools</h1>
<p>Your AI app gets these tools when you <a href="/#connect">connect risks.dev</a>. All of them only read. The <a href="/defense">defensive library</a> has the same tools with fewer guides. There are also <a href="#prompts">ready-made prompts</a>, and guides can be opened <a href="#resources">by address</a>.</p>
${reference.join("\n")}
<h2 id="prompts">Ready-made prompts</h2>
<p>Pick one in an app that supports MCP prompts. In Claude Code, type <code>/</code> to see them. Each one asks you for the details in your chat, and tells the AI not to put them in a risks.dev search.</p>
<div class="table" tabindex="0"><table><thead><tr><th>Prompt</th><th>What it does</th><th>What to fill in</th></tr></thead><tbody>${prompts.map((p) => `<tr><td><code>${p.name}</code></td><td>${esc(p.description)}</td><td>${p.arguments.map((a) => `<code>${a.name}</code>: ${esc(a.description)}`).join("<br>") || "Nothing"}</td></tr>`).join("")}</tbody></table></div>
<h2 id="resources">Guides by address</h2>
<p>Every guide is also an MCP resource at <code>skill://{name}/SKILL.md</code>. The server supports the <a href="https://modelcontextprotocol.io/extensions/skills/overview" rel="nofollow noopener">MCP Skills extension</a>, so an app that supports it can load a guide as a skill. Its list shows a few common guides. The rest open by address.</p>
<h2 id="limits">Limits</h2>
<ul>
<li>A search can be up to 500 characters and returns 25 guides at most. A limit outside a tool's range gets an error.</li>
<li>One request can carry up to 10 messages.</li>
</ul>
</article>`,
  });

  files["wiki.html"] = page({
    path: "/wiki",
    title: "Security wiki: every guide, subject and tool | risks.dev",
    description: `Browse ${guides.length} security guides, ${subjects.length} subjects and ${toolList.length} tools and references.`,
    main: `<article class="wrap prose wiki">
<h1>Wiki</h1>
<p class="lead">Everything in risks.dev, in one place. Read any guide here, or <a href="/#connect">connect your AI app</a> and let it look them up.</p>
<ul class="entries">
<li><a href="/wiki/guides">All guides</a><p>${guides.length} step-by-step guides, A to Z.</p></li>
<li><a href="/wiki/security-tools">Security tools</a><p>${toolList.length} tools, services and references, and the guides that name them.</p></li>
<li><a href="/wiki/mcp-tools">MCP tools and prompts</a><p>What your AI app can do with risks.dev, with examples.</p></li>
</ul>
<h2 id="subjects">Subjects</h2>
<ul class="columns">${subjects.map((s) => `<li><a href="${subjectUrl(s.subdomain)}">${esc(label(s.subdomain))}</a> (${s.count})</li>`).join("\n")}</ul>
</article>`,
  });

  const paths = ["/wiki", "/wiki/guides", "/wiki/security-tools", "/wiki/mcp-tools", ...subjectPages.map((s) => subjectUrl(s.subdomain)), ...guides.map((g) => guideUrl(g.name))];
  return { files, paths, toolCount: toolList.length };
}

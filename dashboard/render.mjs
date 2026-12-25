// Turns the collected data into one self-contained HTML page.

// Paths, countries and error messages come from outside, so escape everything.
const esc = (value) => String(value).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const num = (n) => n.toLocaleString("en-US");
const when = (iso) => `<time datetime="${esc(iso)}">${esc(new Date(iso).toLocaleString("en-US", { dateStyle: "medium", timeStyle: "short" }))}</time>`;
const shortDay = (day) => new Date(`${day}T00:00:00Z`).toLocaleDateString("en-US", { month: "short", day: "numeric", timeZone: "UTC" });

const ICON = { good: "✓", warning: "!", critical: "✕" };
const badge = (level) => `<span class="badge ${level}" aria-hidden="true">${ICON[level]}</span>`;

const tile = (label, value, note = "") => `<div class="tile"><h3>${esc(label)}</h3><p class="value">${esc(value)}</p>${note ? `<p class="note">${note}</p>` : ""}</div>`;

const table = (head, rows) => `<table><thead><tr>${head.map((h) => `<th>${esc(h)}</th>`).join("")}</tr></thead><tbody>${rows
  .map((r) => `<tr>${r.map((c) => `<td>${typeof c === "number" ? num(c) : esc(c)}</td>`).join("")}</tr>`)
  .join("")}</tbody></table>`;

// Round the top of the axis to 1, 2 or 5 times a power of ten.
function axisTop(max) {
  if (max <= 4) return 4;
  const power = 10 ** Math.floor(Math.log10(max));
  return [1, 2, 5, 10].map((m) => m * power).find((v) => v >= max);
}

function columnChart(title, days, key) {
  const W = 520, H = 200, left = 48, right = 8, top = 22, bottom = 26;
  const top_ = axisTop(Math.max(...days.map((d) => d[key])));
  const y = (v) => top + (H - top - bottom) * (1 - v / top_);
  const slot = (W - left - right) / days.length;
  const width = Math.min(24, slot - 2);
  const every = Math.ceil(days.length / 7);
  const grid = [0, top_ / 2, top_]
    .map((v) => `<line class="${v ? "grid" : "axis"}" x1="${left}" x2="${W - right}" y1="${y(v)}" y2="${y(v)}"/><text class="tick" x="${left - 8}" y="${y(v) + 4}" text-anchor="end">${num(v)}</text>`)
    .join("");
  const columns = days
    .map((d, i) => {
      const x = left + slot * i + (slot - width) / 2, h = y(0) - y(d[key]), r = Math.min(4, h);
      const bar = h > 0 ? `<path class="bar" d="M${x} ${y(0)}V${y(d[key]) + r}q0 ${-r} ${r} ${-r}h${width - 2 * r}q${r} 0 ${r} ${r}V${y(0)}z"/>` : "";
      const last = i === days.length - 1;
      const label = last ? `<text class="cap" x="${x + width / 2}" y="${y(d[key]) - 6}" text-anchor="middle">${num(d[key])}</text>` : "";
      const tick = (days.length - 1 - i) % every === 0 ? `<text class="tick" x="${x + width / 2}" y="${H - 8}" text-anchor="middle">${shortDay(d.day)}</text>` : "";
      return `<g class="col" tabindex="0" role="img" aria-label="${shortDay(d.day)}: ${num(d[key])}" data-tip="${shortDay(d.day)}: ${num(d[key])}"><rect class="hit" x="${left + slot * i}" y="${top}" width="${slot}" height="${H - top - bottom}"/>${bar}${label}</g>${tick}`;
    })
    .join("");
  return `<figure><figcaption>${esc(title)}</figcaption><svg viewBox="0 0 ${W} ${H}" role="group" aria-label="${esc(title)}">${grid}${columns}</svg></figure>`;
}

function trafficSection(traffic, history) {
  if (traffic.error) return `<p>Couldn't load traffic: ${esc(traffic.error)}</p>`;
  if (!traffic.connected) {
    return `<div class="empty"><p><strong>Traffic isn't connected yet.</strong> It needs a read-only Cloudflare token.</p>
<ol><li>In Cloudflare, open Manage account, then Account API tokens, and create a custom token.</li>
<li>Give it two permissions: <strong>Account Analytics: Read</strong>, and <strong>Analytics: Read</strong> for the zone risks.dev.</li>
<li>Save the token in <code>${esc(traffic.tokenFile)}</code>, then run <code>npm run dashboard</code>.</li></ol></div>`;
  }
  const days = Object.entries(history).sort(([a], [b]) => a.localeCompare(b)).slice(-30).map(([day, d]) => ({ day, ...d }));
  const { last24h, today, dailyLimit } = traffic;
  const share = (today.worker / dailyLimit) * 100;
  return `<div class="tiles">
${tile("Requests, last 24 hours", num(last24h.visitors), "Not counting this computer")}
${tile("Requests to your MCP server", num(last24h.mcp), "Last 24 hours, not counting this computer")}
${tile("Today's free requests used", `${share < 1 && share > 0 ? "Under 1" : Math.round(share)}%`, `<span class="meter"><span style="width:${Math.min(100, Math.max(share, 0.5))}%"></span></span>${num(today.worker)} of ${num(dailyLimit)}, all requests`)}
</div>
<div class="charts">${columnChart("All requests per day", days, "visitors")}${columnChart("MCP server requests per day", days, "mcp")}</div>
<details><summary>Daily numbers</summary>${table(["Day (UTC)", "All requests", "MCP requests", "Counted toward free limit", "Server errors"], days.map((d) => [shortDay(d.day), d.visitors, d.mcp, d.worker, d.errors]).reverse())}</details>
<div class="charts"><div><h3>Most requested, last 24 hours</h3>${table(["Address", "Requests"], last24h.paths.map((p) => [p.name, p.count]))}</div>
<div><h3>Countries, last 24 hours</h3>${table(["Country", "Requests"], last24h.countries.map((p) => [p.name, p.count]))}</div></div>
<p class="note">These are Cloudflare's estimates, and they include bots and scanners. Days run on UTC time, and today isn't finished.</p>`;
}

function librarySection(library) {
  if (library.error) return `<p>Couldn't check: ${esc(library.error)}</p>`;
  const list = (title, names) => (names.length ? `<details open><summary>${esc(title)} (${names.length})</summary><ul>${names.map((n) => `<li>${esc(n)}</li>`).join("")}</ul></details>` : "");
  const lists = list("New", library.added) + list("Changed", library.changed) + list("Removed", library.removed);
  return `<p>${lists ? "The open-source library has changed since you last copied it." : `All ${num(library.total)} of your guides match the open-source library.`}</p>${lists}
${library.lastGuideChange ? `<p class="note">The library's guides last changed ${when(library.lastGuideChange)}.</p>` : ""}`;
}

export function render(data) {
  const { attention, site, registry, library, deployments, traffic, history } = data;
  const serious = attention.some((a) => a.level === "critical");
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>risks.dev dashboard</title>
<style>
:root { color-scheme: light dark;
  --page: light-dark(#f9f9f9, #0b0b0b); --surface: light-dark(#fff, #191919); --ink: light-dark(#191919, #efefef); --muted: light-dark(#666, #9c9c9c);
  --grid: light-dark(#e7e7e7, #303030); --axis: light-dark(#c2c2c2, #474747); --series: light-dark(#257de0, #338ced); --track: light-dark(#cce3fd, #0e3d7e); }
* { box-sizing: border-box; }
body { margin: 0; background: var(--page); color: var(--ink); font: 1rem/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; }
main { max-width: 72rem; margin: auto; padding: 1.5rem clamp(1rem, 4vw, 2.5rem) 3rem; }
header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline; gap: .25rem 1.5rem; }
h1 { font-size: 1.5rem; margin: 0; } h2 { font-size: 1.15rem; margin: 2.25rem 0 .75rem; } h3, figcaption { font-size: .9rem; font-weight: 600; margin: 0; }
p { margin: 0 0 .5rem; max-width: 70ch; } .note { color: var(--muted); font-size: .875rem; } a { color: inherit; }
.list { list-style: none; margin: 0; padding: 0; background: var(--surface); border-radius: 8px; }
.list li { display: grid; grid-template-columns: 1.5rem minmax(0, 1fr); gap: .15rem .75rem; padding: .7rem 1rem; }
.list li + li { border-top: 1px solid var(--grid); } .list .detail { grid-column: 2; color: var(--muted); font-size: .875rem; overflow-wrap: anywhere; }
.badge { width: 1.5rem; height: 1.5rem; border-radius: 50%; display: grid; place-items: center; font-size: .8rem; font-weight: 700; color: #0b0b0b; }
.good { background: #0aac23; color: #0b0b0b; } .warning { background: #fbb315; } .critical { background: #dc3c3d; color: #fff; }
.tiles, .charts { display: grid; gap: 1rem; } .tiles { grid-template-columns: repeat(auto-fit, minmax(min(14rem, 100%), 1fr)); } .charts { grid-template-columns: repeat(auto-fit, minmax(min(24rem, 100%), 1fr)); margin-block: 1rem; }
.tile, figure, .charts > div, .empty, .panel { background: var(--surface); border-radius: 8px; padding: 1rem; margin: 0; min-width: 0; }
.value { font-size: 2rem; font-weight: 600; line-height: 1.2; margin: .25rem 0; } .tile .note { margin: 0; }
.meter { display: block; height: 8px; border-radius: 4px; background: var(--track); margin: .25rem 0 .4rem; overflow: hidden; } .meter span { display: block; height: 100%; background: var(--series); border-radius: 4px; }
svg { display: block; width: 100%; height: auto; margin-top: .5rem; } .grid { stroke: var(--grid); } .axis { stroke: var(--axis); } .bar { fill: var(--series); } .hit { fill: transparent; }
.tick { fill: var(--muted); font-size: 12px; font-variant-numeric: tabular-nums; } .cap { fill: var(--ink); font-size: 12px; font-weight: 600; } .col:hover .bar, .col:focus .bar { opacity: .75; } .col:focus { outline: 2px solid var(--ink); outline-offset: -2px; }
table { width: 100%; border-collapse: collapse; font-size: .9rem; margin-top: .5rem; } th { color: var(--muted); font-weight: 500; } th, td { padding: .35rem .5rem .35rem 0; text-align: left; border-bottom: 1px solid var(--grid); overflow-wrap: anywhere; }
th:not(:first-child), td:not(:first-child) { text-align: right; font-variant-numeric: tabular-nums; } summary { cursor: pointer; padding: .35rem 0; } code { overflow-wrap: anywhere; } .empty ol { margin: .5rem 0 0; padding-left: 1.25rem; }
.two { display: grid; gap: 0 1rem; grid-template-columns: repeat(auto-fit, minmax(min(24rem, 100%), 1fr)); }
#tip { position: fixed; pointer-events: none; background: var(--ink); color: var(--page); padding: .25rem .5rem; border-radius: 4px; font-size: .85rem; transform: translate(-50%, -130%); }
</style>
</head>
<body>
<main>
<header><h1>risks.dev dashboard</h1><p class="note" id="age" data-at="${esc(data.collectedAt)}">Updated ${when(data.collectedAt)}</p></header>

<section><h2>${attention.length ? (serious ? "Needs fixing" : "Worth a look") : "Everything looks good"}</h2>
${attention.length
    ? `<ul class="list">${attention.map((a) => `<li>${badge(a.level)}<strong>${esc(a.title)}</strong><span class="detail">${esc(a.action)}</span></li>`).join("")}</ul>`
    : `<p>No problems found in the last check.${traffic.connected ? "" : " Traffic isn't included yet."}</p>`}
</section>

<section><h2>Traffic</h2>${trafficSection(traffic, history)}</section>

<div class="two">
<section><h2>Site and server</h2><ul class="list">${site.map((c) => `<li>${badge(c.ok ? "good" : "critical")}<span>${esc(c.name)}</span><span class="detail">${c.ok ? "" : "Failed: "}${esc(c.detail)}</span></li>`).join("")}</ul></section>
<div>
<section><h2>MCP Registry</h2><div class="panel">${registry.error ? `<p>Couldn't check: ${esc(registry.error)}</p>` : registry.listed ? `<p>Listed as <strong>dev.risks/security-skills</strong>, version ${esc(registry.version)}, ${esc(registry.status)}.</p><p class="note">Published ${when(registry.publishedAt)}.</p>` : "<p>Not listed.</p>"}</div></section>
<section><h2>Guides</h2><div class="panel">${librarySection(library)}</div></section>
<section><h2>Recent deployments</h2><div class="panel">${deployments.error ? `<p>Couldn't check: ${esc(deployments.error)}</p>` : `<table><thead><tr><th>When</th><th>Version ID</th></tr></thead><tbody>${deployments.map((d) => `<tr><td>${when(d.at)}</td><td><code title="${esc(d.version)}">${esc(d.version.slice(0, 8))}</code></td></tr>`).join("")}</tbody></table>`}</div></section>
</div>
</div>
</main>
<div id="tip" hidden></div>
<script>
const tip = document.getElementById("tip");
const show = (el) => { const r = (el.querySelector(".bar") || el).getBoundingClientRect(); tip.textContent = el.dataset.tip; tip.style.left = r.left + r.width / 2 + "px"; tip.style.top = r.top + "px"; tip.hidden = false; };
for (const el of document.querySelectorAll(".col")) { el.onmouseenter = el.onfocus = () => show(el); el.onmouseleave = el.onblur = () => { tip.hidden = true; }; }
const age = document.getElementById("age"), hours = (Date.now() - new Date(age.dataset.at)) / 36e5;
if (hours > 36) age.append(" (" + Math.round(hours / 24) + " days old, run npm run dashboard)");
</script>
</body>
</html>
`;
}

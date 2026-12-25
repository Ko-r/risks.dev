// Checks every generated page: links, anchors, duplicate ids and unsafe HTML.
import { readdir, readFile } from "node:fs/promises";

const root = new URL("../public/", import.meta.url);
const index = JSON.parse(await readFile(new URL("../src/skills-index.json", import.meta.url), "utf8"));
const files = (await readdir(root, { recursive: true })).map((f) => f.replaceAll("\\", "/"));
const known = new Set(files);
const pages = new Map();
for (const f of files.filter((f) => f.endsWith(".html"))) pages.set(f, await readFile(new URL(f, root), "utf8"));

let failed = 0;
const check = (label, bad) => {
  if (bad.length) failed++;
  console.log(bad.length ? `  FAIL ${label}: ${bad.length} (${bad.slice(0, 6).join("; ")})` : `  ok   ${label}`);
};
const fileFor = (path) => (path === "/" ? "index.html" : /\.\w+$/.test(path) ? path.slice(1) : `${path.slice(1)}.html`);
const ids = new Map([...pages].map(([f, html]) => [f, [...html.matchAll(/ id="([^"]*)"/g)].map((m) => m[1])]));
const idSets = new Map([...ids].map(([f, list]) => [f, new Set(list)]));

check("every guide has a page", index.skills.filter((s) => !pages.has(`wiki/guides/${s.name}.html`)).map((s) => s.name));
check("no extra guide pages", [...pages.keys()].filter((f) => f.startsWith("wiki/guides/") && !index.skills.some((s) => f === `wiki/guides/${s.name}.html`)));

const broken = new Set();
let links = 0;
for (const [f, html] of pages) {
  for (const [, href] of html.matchAll(/ (?:href|src)="([^"]*)"/g)) {
    if (/^(https?:|mailto:)/.test(href)) continue;
    links++;
    const [address, hash] = href.split("#");
    const path = address.split("?")[0];
    const target = path ? fileFor(path) : f;
    if (!known.has(target) || (hash && !idSets.get(target)?.has(hash))) broken.add(`${f} -> ${href}`);
  }
}
check(`all ${links} internal links and anchors work`, [...broken]);
check("no duplicate ids", [...ids].filter(([f, list]) => list.length !== idSets.get(f).size).map(([f]) => f));
const ALLOWED = new Set("!doctype html head meta title link script body a header img nav main article h1 h2 h3 h4 h5 h6 p strong em del code pre ul ol li div table thead tbody tr th td blockquote hr br input span details summary footer section form label button dl dt dd b noscript".split(" "));
check("only expected HTML tags", [...pages].flatMap(([f, html]) => [...html.matchAll(/<\/?([!a-z][a-z0-9]*)/gi)].map((m) => m[1].toLowerCase()).filter((t) => !ALLOWED.has(t)).map((t) => `${f}: ${t}`)));
check("no inline scripts, styles or event handlers", [...pages].filter(([, html]) => /<script(?! src="\/)|<[^>]+ (on\w+|style)=|href="(javascript|data):/i.test(html)).map(([f]) => f));
check("each page has one title and one h1", [...pages].filter(([, html]) => (html.match(/<title>[^<]+<\/title>/g) || []).length !== 1 || (html.match(/<h1[ >]/g) || []).length !== 1).map(([f]) => f));

console.log(failed ? `\n${failed} failed` : `\nAll wiki checks passed (${pages.size} pages)`);
process.exit(failed ? 1 : 0);

// Audits every guide: code that can't be parsed, dead links, unknown or retired
// framework IDs, references to guides that don't exist, missing credits and
// search results that have slipped.
//
//   npm run audit               everything, about two minutes
//   npm run audit -- --offline  no network, under 30 seconds
//   npm run audit -- --accept   remember what's found now as fine
//
// It reads guides and never runs anything from them: code is only parsed. It
// writes dashboard/output/audit.md (not in Git), marks each finding NEW or KNOWN
// and exits with an error only when something NEW is broken. Accepted findings
// are in scripts/audit-known.json. A language whose program isn't installed is
// skipped and the report says so.
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import { parse, parseAllDocuments } from "yaml";
import { searchSkills } from "../src/router.js";

const ROOT = fileURLToPath(new URL("../", import.meta.url));
const OUT = `${ROOT}dashboard/output/`;
const KNOWN = `${ROOT}scripts/audit-known.json`;
const CACHE = `${OUT}audit-cache.json`;
const DAY = 86_400_000;
const AGENT = "Mozilla/5.0 (compatible; link check)";
const PARALLEL = 4;

export const hash = (text) => createHash("sha256").update(text).digest("hex").slice(0, 12);

// ---------- Code blocks ----------

const LANGUAGES = {
  bash: "shell", sh: "shell", shell: "shell", zsh: "shell", python: "python", py: "python", python3: "python",
  powershell: "powershell", pwsh: "powershell", ps1: "powershell", javascript: "javascript", js: "javascript", mjs: "javascript",
  json: "json", yaml: "yaml", yml: "yaml", kql: "kql", kusto: "kql",
};

// Every fenced block, with the line its code starts on.
export function fencedBlocks(text) {
  const blocks = [];
  let open = null;
  text.split("\n").forEach((line, i) => {
    const fence = /^([ \t]*)(`{3,}|~{3,})[ \t]*([^`\s]*)(.*)$/.exec(line.replace(/\r$/, ""));
    if (!open) {
      if (fence) open = { indent: fence[1].length, mark: fence[2], label: fence[3].toLowerCase(), line: i + 2, lines: [] };
    } else if (fence && fence[2][0] === open.mark[0] && fence[2].length >= open.mark.length && !fence[3] && !fence[4].trim()) {
      blocks.push({ label: open.label, line: open.line, code: open.lines.join("\n") });
      open = null;
    } else open.lines.push(line.replace(/\r$/, "").replace(new RegExp(`^[ \\t]{0,${open.indent}}`), ""));
  });
  return blocks;
}

const PROMPT = /^(?:\$ |PS [^>\n]*> |PS> |>>> |[\w-]+@[\w-]+:\S*[$#] |msf\d?\b[^>\n]*> |\(gdb\) |Pacu[^>\n]*> |meterpreter > |mimikatz # )/m;

// The blocks that can be parsed, plus the Python that shell blocks hand to Python.
export function codeToParse(text) {
  const found = [];
  for (const block of fencedBlocks(text)) {
    const shebang = /^#!.*\b(python|bash|sh)\b/.exec(block.code);
    const lang = LANGUAGES[block.label] ?? (!block.label && shebang ? (shebang[1] === "python" ? "python" : "shell") : null);
    if (!lang) continue;
    // A copy of a terminal session, with prompts and output, isn't a script.
    if ((lang === "shell" || lang === "powershell" || lang === "python") && PROMPT.test(block.code)) continue;
    found.push({ lang, line: block.line, code: block.code });
    if (lang !== "shell") continue;
    const lines = block.code.split("\n");
    for (let i = 0; i < lines.length; i++) {
      const start = /\bpython[\d.]*\b[^|;&]*<<-?\s*(['"]?)(\w+)\1/.exec(lines[i]);
      if (!start) continue;
      const end = lines.findIndex((l, j) => j > i && l.trim() === start[2]);
      if (end > i) found.push({ lang: "python", line: block.line + i + 1, code: lines.slice(i + 1, end).join("\n") });
    }
  }
  return found;
}

// <your-server> and the like are meant to be replaced. A block that only fails
// because of them is fine.
export const fillIn = (code) => code.replace(/<(?![<=(\s-])(?:[^<>\n]{0,70}[^<>\s=-])?>/g, "PLACEHOLDER");

const run = (program, args, input, timeout = 120_000) =>
  new Promise((done) => {
    const child = execFile(program, args, { timeout, maxBuffer: 1 << 26, windowsHide: true }, (error, stdout, stderr) =>
      done({ ok: !error, code: error?.code, stdout, stderr }));
    child.stdin.on("error", () => {});
    child.stdin.end(input);
  });

async function pool(items, size, work) {
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(size, items.length) }, async () => {
    while (next < items.length) { const i = next++; await work(items[i], i); }
  }));
}

const PYTHON = `
import ast, json, sys, textwrap, warnings
warnings.simplefilter("ignore")
def check(code):
    code = "\\n".join("" if l.lstrip().startswith(("!", "%")) else l for l in code.split("\\n"))
    for attempt in (code, textwrap.dedent(code)):
        try:
            ast.parse(attempt)
            return None
        except (SyntaxError, ValueError) as e:
            error = [getattr(e, "lineno", 1) or 1, str(getattr(e, "msg", e))]
    return error
print(json.dumps([check(c) for c in json.load(sys.stdin)]))
`;

// Windows PowerShell and PowerShell 7 share this parser. 5.1 doesn't know the newer operators.
const POWERSHELL = `
$ErrorActionPreference = 'Stop'
$list = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([Console]::In.ReadToEnd())) | ConvertFrom-Json
$out = @(foreach ($code in $list) {
  $tokens = $null; $errors = $null
  $null = [System.Management.Automation.Language.Parser]::ParseInput($code, [ref]$tokens, [ref]$errors)
  if ($errors.Count) { ,@($errors[0].Extent.StartLineNumber, $errors[0].Message, $errors[0].Extent.Text, $errors[0].ErrorId) } else { ,$null }
})
ConvertTo-Json -InputObject $out -Depth 4 -Compress
`;
const NEWER_POWERSHELL = /^(?:&&|\|\||\?\??=?|\?\.)$/;

// The first program that answers one good and one bad snippet correctly.
async function firstThatWorks(candidates, works) {
  for (const candidate of candidates) if (await works(candidate)) return candidate;
  return null;
}

async function parsePython(codes) {
  const ask = async ([program, ...args], list) => {
    const res = await run(program, [...args, "-I", "-X", "utf8", "-c", PYTHON], JSON.stringify(list));
    if (!res.ok) throw new Error(res.stderr.slice(0, 200));
    return JSON.parse(res.stdout);
  };
  const python = await firstThatWorks(
    [["py", "-3"], ["python3"], ["python"]],
    // The f-string check needs Python 3.8+, and match needs 3.10+.
    (p) => ask(p, ["match 1:\n case _: pass", "def ("]).then(([good, bad]) => !good && !!bad, () => false),
  );
  if (!python) return null;
  return (await ask(python, codes)).map((e) => e && { line: e[0], message: e[1] });
}

async function parsePowerShell(codes) {
  const ask = async (program, list) => {
    const res = await run(program, ["-NoProfile", "-NonInteractive", "-Command", POWERSHELL], Buffer.from(JSON.stringify(list)).toString("base64"));
    if (!res.ok) throw new Error(res.stderr.slice(0, 200));
    return JSON.parse(res.stdout);
  };
  const shell = await firstThatWorks(["pwsh", "powershell"], (p) => ask(p, ["Get-Date", "if ("]).then(([good, bad]) => !good && !!bad, () => false));
  if (!shell) return null;
  return (await ask(shell, codes)).map((e) =>
    !e || NEWER_POWERSHELL.test(e[2]) || /MaliciousContent/.test(e[3]) ? null : { line: e[0], message: e[1] });
}

async function parseShell(codes) {
  const bash = await firstThatWorks(
    ["C:/Program Files/Git/bin/bash.exe", "bash"],
    async (p) => (await run(p, ["-n"], "echo ok\n")).ok && /syntax error/.test((await run(p, ["-n"], "if then\n")).stderr),
  );
  if (!bash) return null;
  const results = [], check = (code) => run(bash, ["-n"], code, 20_000);
  const one = async (i) => {
    const res = await check(`${codes[i].replace(/\r/g, "")}\n`);
    const error = /line (\d+): (.*)/.exec(res.stderr);
    results[i] = res.ok ? null : { line: Number(error?.[1] ?? 1), message: error?.[2] ?? "bash can't parse it" };
  };
  // Starting bash is slow, so blocks that can't run into each other are checked
  // together, each in its own brackets. A batch that fails is checked one by one.
  const even = (code, mark) => (code.split(mark).length - 1) % 2 === 0;
  const together = codes.map((_, i) => i).filter((i) => !/<<|\\$/.test(codes[i].trimEnd()) && ['"', "'", "`"].every((m) => even(codes[i], m)));
  const alone = new Set(codes.map((_, i) => i));
  const batches = Array.from({ length: Math.ceil(together.length / 25) }, (_, n) => together.slice(n * 25, n * 25 + 25));
  await pool(batches, PARALLEL, async (batch) => {
    const res = await check(batch.map((i) => `(\n:\n${codes[i].replace(/\r/g, "")}\n)\n`).join(""));
    if (res.ok && !res.stderr) for (const i of batch) { results[i] = null; alone.delete(i); }
  });
  await pool([...alone], PARALLEL, one);
  return results;
}

async function parseJavaScript(codes) {
  const results = [];
  await pool(codes, PARALLEL, async (code, i) => {
    try { new vm.Script(code); results[i] = null; return; } catch {}
    try { new vm.Script(`(async()=>{\n${code}\n})`); results[i] = null; return; } catch {}
    const res = await run(process.execPath, ["--input-type=module", "--check"], code);
    results[i] = res.ok ? null : { line: Number(/\[stdin\]:(\d+)/.exec(res.stderr)?.[1] ?? 1), message: /SyntaxError: .*/.exec(res.stderr)?.[0] ?? "it doesn't parse" };
  });
  return results;
}

// JSON as guides write it: comments, one object per line, or part of an object.
export function jsonProblem(code) {
  const bare = code.replace(/("(?:\\.|[^"\\\n])*")|\/\/[^\n]*|\/\*[^]*?\*\//g, (_, string) => string ?? "");
  if (/\.\.\.|…/.test(bare)) return null; // shortened on purpose
  const parses = (text) => { try { JSON.parse(text); return true; } catch { return false; } };
  if (parses(bare) || parses(`{${bare}}`) || parses(`[${bare.replace(/\}\s*\n\s*\{/g, "},{")}]`)) return null;
  const lines = bare.split("\n").filter((l) => l.trim());
  if (lines.every(parses)) return null;
  try { JSON.parse(bare); } catch (e) { return { line: Number(/line (\d+)/.exec(e.message)?.[1] ?? 1), message: e.message.slice(0, 140) }; }
}

export function yamlProblem(code) {
  if (/\{\{|\{%|<%/.test(code)) return null; // a template, not YAML yet
  const error = [parseAllDocuments(code, { uniqueKeys: true, logLevel: "silent" })].flat().flatMap((d) => d.errors ?? [])[0];
  return error ? { line: error.linePos?.[0].line ?? 1, message: error.message.split("\n")[0] } : null;
}

// Only the mistake guides have made: there is no KQL parser here.
export function kqlProblem(code) {
  const at = code.split("\n").findIndex((l) => /^\s*--(?:\s|$)/.test(l));
  return at < 0 ? null : { line: at + 1, message: "KQL comments start with //, not --" };
}

const PARSERS = {
  python: parsePython, shell: parseShell, powershell: parsePowerShell, javascript: parseJavaScript,
  json: async (codes) => codes.map(jsonProblem), yaml: async (codes) => codes.map(yamlProblem), kql: async (codes) => codes.map(kqlProblem),
};

// blocks: [{ lang, code, ... }]. Returns the ones that don't parse, and the
// languages that couldn't be checked. `passed` remembers blocks that were fine.
export async function parseAll(blocks, passed = new Set()) {
  const bad = [], skipped = [];
  await Promise.all(Object.entries(PARSERS).map(async ([lang, parser]) => {
    const mine = blocks.filter((b) => b.lang === lang && !passed.has(hash(`${lang}\n${b.code}`)));
    if (!mine.length) return;
    let first = await parser(mine.map((b) => b.code)).catch(() => null);
    if (!first) { skipped.push(`${lang}: no program that can parse it was found, so ${mine.length} blocks weren't checked`); return; }
    const retry = mine.map((b, i) => (first[i] && fillIn(b.code) !== b.code ? i : -1)).filter((i) => i >= 0);
    if (retry.length) (await parser(retry.map((i) => fillIn(mine[i].code)))).forEach((error, j) => { if (!error) first[retry[j]] = null; });
    mine.forEach((b, i) => (first[i] ? bad.push({ ...b, error: first[i] }) : passed.add(hash(`${lang}\n${b.code}`))));
  }));
  return { bad, skipped };
}

// ---------- References, credits and counts ----------

// Names of guides that a guide mentions and that don't exist, or that a
// defensive guide points to and the defensive library leaves out.
export function badReferences(name, text, names, defensive) {
  const verbs = [...new Set([...names].map((n) => n.split("-")[0]))].join("|");
  const body = text.replace(/^---\n[^]*?\n---\n/, "").replace(/https?:\/\/\S+/g, "");
  const found = new Map();
  for (const [word] of body.matchAll(new RegExp(`(?<![\\w/.-])(?:${verbs})(?:-[a-z0-9]+){2,}(?![\\w/-]|\\.\\w)`, "g"))) {
    if (word === name) continue;
    if (!names.has(word)) found.set(word, "doesn't exist");
    else if (defensive.has(name) && !defensive.has(word)) found.set(word, "isn't in the defensive library");
  }
  return [...found];
}

const HELPER = /(?<![\w/.-])(?:scripts|references|assets)\/[\w-]+\.(?:py|sh|ps1|md|json|ya?ml)\b/;

function creditProblems(name, text, sources, notice) {
  const header = parse(/^---\n([^]*?)\n---\n/.exec(text)[1]);
  const bad = [];
  if (!header.author || !header.license) bad.push("it has no author or no license");
  if (header.source) {
    const repo = String(header.source).replace(/\/(?:blob|tree)\/.*$/, "");
    if (!notice.includes(repo)) bad.push(`NOTICE doesn't name its source, ${repo}`);
  } else if (sources.has(name)) bad.push("it's listed in growth/sources.json but has no source line");
  // The guides without a source line are from the original library, which NOTICE names.
  return bad;
}

// "648 guides" in a page or document must be one of the real numbers. "More than 800" is fine.
export function wrongCounts(text, counts) {
  return [...text.matchAll(/(?<!\b(?:more than|over) )\b(\d{3,4})\s+(?:[\w-]+\s+){0,3}?guides\b/gi)]
    .filter(([, n]) => !counts.includes(Number(n)))
    .map(([found]) => found.replace(/\s+/g, " "));
}

// ---------- Framework IDs ----------

async function download(url, json = true) {
  const res = await fetch(url, { signal: AbortSignal.timeout(60_000), headers: { "user-agent": AGENT } });
  if (!res.ok) throw new Error(`${new URL(url).host} returned ${res.status}`);
  return json ? res.json() : res.text();
}

async function officialIds() {
  const attack = {};
  const releases = await download("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/index.json");
  for (const { versions } of releases.collections) {
    for (const o of (await download(versions[0].url)).objects) {
      for (const ref of o.external_references ?? []) {
        if (!/^mitre-(?:\w+-)?attack$/.test(ref.source_name) || !ref.external_id) continue;
        const dead = o.revoked ? "revoked" : o.x_mitre_deprecated ? "deprecated" : "";
        if (!attack[ref.external_id] || !dead) attack[ref.external_id] = [o.name, dead];
      }
    }
  }
  const manifest = await download("https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/v6/ATLAS-latest.yaml", false);
  const atlasText = /^ATLAS-[\d.]+\.yaml\s*$/.test(manifest)
    ? await download(`https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/v6/${manifest.trim()}`, false)
    : manifest;
  const atlasData = parse(atlasText, { maxAliasCount: -1 });
  const atlas = Object.fromEntries(["tactics", "techniques", "mitigations"].flatMap((k) => Object.entries(atlasData[k])).map(([id, v]) => [id, v.name]));
  const d3fend = (await download("https://d3fend.mitre.org/api/technique/all.json"))["@graph"].flatMap((t) => [t["rdfs:label"], t["d3f:d3fend-id"]].flat().filter(Boolean));
  const csfData = (await download("https://csrc.nist.gov/extensions/nudp/services/json/nudp/framework/version/csf_2_0_0/export/json?element=all")).response.elements.elements;
  const withdrawn = new Set(csfData.filter((e) => e.element_type === "withdraw_reason").map((e) => e.element_identifier.slice(3)));
  const csf = csfData.filter((e) => /^(?:function|category|subcategory)$/.test(e.element_type) && !withdrawn.has(e.element_identifier)).map((e) => e.element_identifier);
  const airmf = (await download("https://airc.nist.gov/docs/playbook.json")).map((e) => e.title.replace(" ", "-"));
  const versions = `ATT&CK ${releases.collections[0].versions[0].version}, ATLAS ${atlasData.collection.version}`;
  return { at: Date.now(), versions, attack, atlas, d3fend, csf, withdrawn: [...withdrawn], airmf };
}

// Every ID in one guide that isn't in the current release: [id, why]
export function idProblems(text, ids) {
  const found = new Map();
  const header = parse(/^---\n([^]*?)\n---\n/.exec(text)?.[1] ?? "") ?? {};
  // "T1574.001, formerly T1574.002" is right as it is.
  text = text.split("\n").filter((l) => !/formerly|retired|withdrawn/i.test(l)).join("\n");
  for (const [id] of text.matchAll(/(?<![\w./=-])(?:T[01]\d{3}(?:\.\d{3})?|TA0\d{3})(?![\w-]|\.\d)/g)) {
    const known = ids.attack[id];
    if (!known) found.set(id, "isn't an ATT&CK ID");
    else if (known[1]) found.set(id, `is ${known[1]} in ATT&CK (${known[0]})`);
  }
  for (const [id] of text.matchAll(/(?<![\w.-])AML\.(?:TA|T|M)\d{4}(?:\.\d{3})?(?![\w])/g)) if (!ids.atlas[id]) found.set(id, "isn't in ATLAS");
  for (const [id] of text.matchAll(/(?<![\w.-])(?:GV|ID|PR|DE|RS|RC)\.[A-Z]{2}(?:-\d\d)?(?![\w-])/g)) {
    if (!ids.csf.includes(id)) found.set(id, ids.withdrawn.includes(id) ? "was withdrawn in CSF 2.0" : "isn't in CSF 2.0");
  }
  for (const id of header.nist_ai_rmf ?? []) if (!ids.airmf.includes(id)) found.set(id, "isn't in the AI RMF");
  for (const id of header.d3fend_techniques ?? []) if (!ids.d3fend.includes(id)) found.set(id, "isn't a D3FEND technique");
  return [...found];
}

// ---------- Links ----------

const NOT_REAL = /(?:^|\.)(?:example|test|local|localhost|internal|corp|lan|invalid|onion)(?:\.[a-z]+)?$|example\.|(?:^|[.-])(?:evil|attacker|malicious|target|victim|yourdomain|yourcompany|your-|company\.com|mycompany|acme|contoso|fabrikam|phish|c2)|^(?:\d+\.){3}\d+$|^\[/i;

// XML namespaces, sign-in issuers, sample addresses, and two sites that answer 404 to
// everything but a browser. None of these can be tested this way.
const NOT_A_PAGE = /^https?:\/\/(?:schemas\.|token\.actions\.|acs\.amazonaws\.com|atlas\.mitre\.org\/.|docs\.cyberark\.com|allowed-domain\.com|management\.guardicore\.com|api\.npmjs\.org\/downloads\/)|github\.com\/(?:org|myorg|owner|login\/oauth)\b|\/@?acme\b/i;

// The addresses worth testing. Downloads inside code count, but other addresses
// in code are usually API endpoints or samples.
export function linksIn(text) {
  const prose = text.replace(/^[ \t]*(```|~~~)[^]*?^[ \t]*\1/gm, "");
  const code = fencedBlocks(text).map((b) => b.code).join("\n")
    .split("\n").filter((l) => /\b(?:wget|git clone|curl\b.*\s-[a-zA-Z]*[oOL])|\.(?:zip|gz|tgz|msi|exe|deb|rpm|sh|ps1|jar)\b/.test(l)).join("\n");
  const links = new Set();
  for (let [url] of `${prose}\n${code}`.matchAll(/https?:\/\/[^\s<>"'`\]|\\^]+/g)) {
    while (/[.,;:*!?]$/.test(url) || (url.endsWith(")") && url.split(")").length > url.split("(").length) || (url.endsWith("}") && !url.includes("{"))) url = url.slice(0, -1);
    if (/[{}$*]|\.\.\.|…|[<>]|\bXXX|YOUR[_-]|_ID\b/.test(url)) continue;
    let host;
    try { host = new URL(url).hostname; } catch { continue; }
    if (!host.includes(".") || NOT_REAL.test(host) || NOT_A_PAGE.test(url)) continue;
    links.add(url.split("#")[0]);
  }
  return [...links];
}

export async function tryLink(url, get = fetch) {
  try {
    const res = await get(url, { signal: AbortSignal.timeout(15_000), headers: { "user-agent": AGENT, accept: "text/html,*/*" } });
    await res.body?.cancel();
    return { status: res.status, final: res.url };
  } catch (e) {
    const code = e.cause?.code;
    return { status: code === "ENOTFOUND" ? "no such site" : "unknown" };
  }
}
export const isDead = (status) => status === 404 || status === 410 || status === "no such site";

// Download servers and sign-in pages, where a redirect is expected.
const USUAL_REDIRECT = /githubusercontent\.com$|amazonaws\.com$|^(?:login|accounts)\./;

// At most two requests at once to one site. Stops at the deadline.
async function testLinks(urls, deadline, seen) {
  const queue = urls.filter((u) => !(seen[u] && !isDead(seen[u].status) && Date.now() - seen[u].at < 30 * DAY))
    .sort((a, b) => (seen[a]?.at ?? 0) - (seen[b]?.at ?? 0));
  const busy = new Map(), dead = [], moved = [];
  let reached = 0;
  await Promise.all(Array.from({ length: 16 }, async () => {
    while (queue.length && Date.now() < deadline) {
      const i = queue.findIndex((u) => (busy.get(new URL(u).host) ?? 0) < 2);
      if (i < 0) { await new Promise((r) => setTimeout(r, 200)); continue; }
      const [url] = queue.splice(i, 1), host = new URL(url).host;
      busy.set(host, (busy.get(host) ?? 0) + 1);
      let result = await tryLink(url);
      if (isDead(result.status)) result = await tryLink(url); // only a second failure counts
      busy.set(host, busy.get(host) - 1);
      seen[url] = { ...result, at: Date.now() };
      reached++;
    }
  }));
  const site = (u) => new URL(u).hostname.split(".").slice(-2).join(".");
  for (const url of urls) {
    const r = seen[url];
    if (!r) continue;
    if (isDead(r.status)) dead.push([url, r.status]);
    else if (r.final && site(r.final) !== site(url) && !USUAL_REDIRECT.test(new URL(r.final).host)) moved.push([url, r.final.split("?")[0]]);
  }
  return { dead, moved, reached, waiting: queue.length };
}

// ---------- Advice that's out of date ----------

const RETIRED = {
  "the AzureAD and MSOnline modules are retired. Use Microsoft Graph PowerShell or Microsoft Entra PowerShell": /\b(?:Connect-AzureAD|Connect-MsolService|Get-MsolUser|Get-AzureADUser|Install-Module (?:-Name )?(?:AzureAD|MSOnline))\b/,
  "apt-key is gone from current Debian and Ubuntu": /\bapt-key add\b/,
  "BOD 22-01 was cancelled. BOD 26-04 replaced it": /\bBOD 22-01\b/,
  "NIST SP 800-61 Revision 2 was withdrawn. Revision 3 replaced it": /\b800-61 ?(?:r|rev\.? ?|revision )2\b/i,
  "PCI DSS 3.2.1 is retired": /\bPCI[ -]DSS (?:v(?:ersion )?)?3\.2\b/i,
  "CrackMapExec is archived. NetExec (nxc) replaced it": /\b(?:crackmapexec|cme) (?:smb|ldap|winrm|mssql|wmi|ssh|rdp)\b/,
  "WMIC is removed from current Windows. Use Get-CimInstance": /^\s*wmic(?:\.exe)? (?:process|service|path|\/)/i,
};

// A line that says it's old isn't advice to use it.
const SAYS_SO = /retir|cancel|withdr|formerly|replaced|superseded|deprecated|removed|archived|no longer/i;

// ---------- NEW or KNOWN ----------

export const keyOf = (f) => `${f.check} | ${f.guide} | ${hash(f.text)}`;
export function mark(findings, known) {
  return findings.map((f) => ({ ...f, key: keyOf(f), fresh: !(keyOf(f) in known) }));
}
export const failing = (marked) => marked.filter((f) => f.fresh && f.broken);

// ---------- The run ----------

async function main() {
  const started = Date.now();
  const offline = process.argv.includes("--offline"), accept = process.argv.includes("--accept");
  mkdirSync(OUT, { recursive: true });
  const read = (path) => readFileSync(`${ROOT}${path}`, "utf8").replace(/\r\n/g, "\n");
  const cache = existsSync(CACHE) ? JSON.parse(readFileSync(CACHE, "utf8")) : {};
  const names = new Set(readdirSync(`${ROOT}public/skills`));
  const guides = [...names].map((name) => ({ name, text: read(`public/skills/${name}/SKILL.md`) }));
  const index = JSON.parse(read("src/skills-index.json"));
  const defensive = new Set(JSON.parse(read("src/defense-guides.json")));
  const notice = read("NOTICE");
  const imported = new Set(Object.values(JSON.parse(read("growth/sources.json"))).flatMap((s) => [s.imported].flat().flatMap((i) => (Array.isArray(s.imported) ? i.name : Object.values(i).map((v) => v.name)))));
  const findings = [], skipped = [], counts = [];
  const add = (check, guide, text, problem, extra = {}) => findings.push({ check, guide, text, problem, broken: true, ...extra });

  // Code
  const blocks = guides.flatMap((g) => codeToParse(g.text).map((b) => ({ ...b, guide: g.name })));
  const passed = new Set(cache.passed ?? []);
  const parsed = await parseAll(blocks, passed);
  skipped.push(...parsed.skipped);
  for (const b of parsed.bad) add("code", b.guide, b.code, `${b.lang} doesn't parse: ${b.error.message}`, { line: b.line + b.error.line - 1 });
  counts.push(`${blocks.length} code blocks parsed (${Object.entries(Object.groupBy(blocks, (b) => b.lang)).map(([l, list]) => `${list.length} ${l}`).join(", ")})`);
  skipped.push("KQL is only checked for -- comments, and SPL and other query languages not at all: their parsers aren't part of this project");

  // References, helper files, credits and counts
  for (const g of guides) {
    for (const [word, why] of badReferences(g.name, g.text, names, defensive)) add("reference", g.name, word, `it mentions the guide ${word}, which ${why}`);
    const helper = g.text.split("\n").find((l) => HELPER.test(l) && !/\bFile:/.test(l));
    if (helper && !/helper files|never published/i.test(g.text)) add("helper note", g.name, HELPER.exec(helper)[0], "it mentions helper files without the note that they aren't included");
    for (const problem of creditProblems(g.name, g.text, imported, notice)) add("credit", g.name, problem, problem);
    for (const [what, pattern] of Object.entries(RETIRED)) {
      const hit = g.text.split("\n").findIndex((l) => pattern.test(l) && !SAYS_SO.test(l));
      if (hit >= 0) add("outdated", g.name, g.text.split("\n")[hit].trim(), what, { line: hit + 1, broken: false });
    }
  }
  const totals = [guides.length, defensive.size, guides.length - defensive.size];
  for (const path of ["README.md", "server.json", "public/llms.txt", "public/index.html", "public/defense.html", "src/mcp.js", "src/defense.js"]) {
    if (existsSync(`${ROOT}${path}`)) for (const wrong of wrongCounts(read(path), totals)) add("count", path, wrong, `"${wrong}", but there are ${totals[0]} guides, ${totals[1]} of them defensive`, { broken: false });
  }

  // Search: every guide should come first for its own name
  const libraries = [["search", index], ["search (defense)", { skills: index.skills.filter((s) => defensive.has(s.name)) }]];
  for (const [check, library] of libraries) {
    for (const s of library.skills) {
      const [first] = searchSkills(library, s.name.replaceAll("-", " "), { limit: 1 });
      if (first?.name !== s.name) add(check, s.name, "own name", `searching its own name finds ${first?.name} first`);
    }
  }

  // Framework IDs
  let ids = cache.ids;
  if (!offline && !(Date.now() - ids?.at < 7 * DAY)) {
    try { ids = await officialIds(); } catch (e) { skipped.push(`Newer framework releases: ${e.message}`); }
  }
  if (ids) {
    for (const g of guides) for (const [id, why] of idProblems(g.text, ids)) add("id", g.name, id, `${id} ${why}`);
    counts.push(`IDs checked against ${ids.versions}, CSF 2.0, the AI RMF and D3FEND, as downloaded ${new Date(ids.at).toISOString().slice(0, 10)}`);
  } else skipped.push("Framework IDs: no copy of the official lists yet. Run once without --offline");

  // Links
  const seen = cache.links ?? {};
  if (!offline) {
    const users = {};
    for (const g of guides) for (const url of linksIn(g.text)) (users[url] ??= []).push(g.name);
    const links = await testLinks(Object.keys(users), started + 100_000, seen);
    for (const [url, status] of links.dead) for (const guide of users[url]) add("link", guide, url, `${url} is dead (${status})`);
    // The new site is part of what's remembered, so a link that moves again is NEW again.
    for (const [url, final] of links.moved) add("moved link", users[url][0], `${url} ${new URL(final).host}`, `${url} now leads to ${final}. Check that it's still the same thing`, { broken: false });
    counts.push(`${Object.keys(users).length} links, ${links.reached} tested now and the rest within the last 30 days`);
    if (links.waiting) skipped.push(`${links.waiting} links weren't reached in time. They go first next run`);
  } else skipped.push("Links: not tested with --offline");

  // A failed link isn't cached as good, and only blocks that still exist are remembered.
  const current = new Set(blocks.map((b) => hash(`${b.lang}\n${b.code}`)));
  writeFileSync(CACHE, JSON.stringify({ passed: [...passed].filter((h) => current.has(h)), links: seen, ids }));

  const known = existsSync(KNOWN) ? JSON.parse(readFileSync(KNOWN, "utf8")) : {};
  const marked = mark(findings, known);
  if (accept) {
    for (const f of marked) known[f.key] ??= f.problem.slice(0, 160);
    writeFileSync(KNOWN, `${JSON.stringify(Object.fromEntries(Object.entries(known).sort()), null, 1)}\n`);
  }
  const line = (f) => `- ${f.check}: ${f.guide}${f.line ? `, line ${f.line}` : ""}: ${f.problem}`;
  const section = (title, lines) => (lines.length ? `\n## ${title}\n\n${lines.join("\n")}\n` : "");
  const fresh = marked.filter((f) => f.fresh), old = marked.filter((f) => !f.fresh);
  const report = `# risks.dev audit, ${new Date().toLocaleString("en-US")}

${fresh.length} NEW findings (${failing(marked).length} broken), ${old.length} KNOWN. ${guides.length} guides, ${((Date.now() - started) / 1000).toFixed(0)} seconds.
${section("NEW and broken", failing(marked).map(line))}${section("NEW, worth a look", fresh.filter((f) => !f.broken).map(line))}${section("KNOWN", Object.entries(Object.groupBy(old, (f) => f.check)).map(([check, list]) => `- ${check}: ${list.length}`))}${section("Not checked", skipped.map((s) => `- ${s}`))}${section("Looked at", counts.map((c) => `- ${c}`))}`;
  writeFileSync(`${OUT}audit.md`, report);
  console.log(report.length > 6000 ? `${report.slice(0, 6000)}\n... the rest is in dashboard/output/audit.md` : report);
  if (accept) console.log(`Accepted. ${Object.keys(known).length} findings are in scripts/audit-known.json.`);
  else if (failing(marked).length) process.exitCode = 1;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) await main();

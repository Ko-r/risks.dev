// Checks that every correction in scripts/fix-guides.mjs is in the published guides.
import { readFile, readdir } from "node:fs/promises";
import { FIXES, HELPERS, fixGuide } from "../scripts/fix-guides.mjs";
import { INSTALLS, TOOLS } from "../scripts/corrections/install.mjs";

const root = new URL("../", import.meta.url);
const read = async (name) => (await readFile(new URL(`public/skills/${name}/SKILL.md`, root), "utf8")).replace(/\r\n/g, "\n");
let pass = 0, fail = 0;
const check = (name, bad) => { bad.length ? fail++ : pass++; console.log(`${bad.length ? "FAIL" : "PASS"}  ${name}${bad.length ? `: ${bad.slice(0, 5).join(", ")}` : ""}`); };

const touched = [...new Set([...Object.keys(FIXES), ...HELPERS])];
const text = Object.fromEntries(await Promise.all(touched.map(async (n) => [n, await read(n)])));
check("every correction is in place", Object.entries(FIXES).flatMap(([n, [, ...edits]]) => edits.filter((e) => (typeof e === "function" ? e(text[n]) !== text[n] : !text[n].includes(e[1]))).map(() => n)));
check("text corrected everywhere is gone", Object.entries(FIXES).flatMap(([n, [, ...edits]]) => edits.filter((e) => typeof e !== "function" && e[2] && text[n].includes(e[0])).map(() => n)));
check("changed guides carry one note", touched.filter((n) => text[n].split("**Note from risks.dev:**").length !== 2));
check("applying corrections again changes nothing", touched.filter((n) => fixGuide(n, text[n]) !== text[n]));

const RISKY = ["detecting-compromised-cloud-credentials", "detecting-misconfigured-azure-storage", "eradicating-malware-from-infected-systems", "implementing-honeypot-for-ransomware-detection", "implementing-siem-correlation-rules-for-apt", "implementing-soar-automation-with-phantom", "performing-cloud-forensics-investigation", "performing-deception-technology-deployment", "triaging-security-incident-with-ir-playbook"];
check("guides with disruptive steps say to get approval", RISKY.filter((n) => !/get approval first/i.test(text[n] ?? "")));

// CISA replaced BOD 22-01 with BOD 26-04, so any guide naming the old rule must name the new one too.
const oldRule = [];
for (const n of await readdir(new URL("public/skills", root))) { const t = await read(n); if (/BOD[ -]?22-01/i.test(t) && !/BOD 26-04/.test(t)) oldRule.push(n); }
check("no guide uses the cancelled BOD 22-01 deadline", oldRule);

// In these guides, nothing is piped into a shell or downloaded from a moving "latest" link,
// and every SHA-256 is a full one that the install depends on.
const PIPED = /(?:curl|wget)[^\n|]*(?:\\\n[^\n|]*)*\|\s*(?:sudo )?(?:\S*\/)?(?:ba)?sh\b|sh -c ["'][^\n]*\$\(curl|\bIEX \(I?WR/i;
check("corrected installs use fixed versions and aren't piped to a shell", Object.keys(INSTALLS).filter((n) => PIPED.test(text[n]) || /releases\/latest\/download|kube-bench\/main\/|@latest/.test(text[n])));
check("every checksum is complete and used", Object.keys(INSTALLS).filter((n) => [...text[n].matchAll(/^\s*echo "(\S+)  (\S+)" \| sha256sum(.*)$/gm)].some(([, sum, file, rest]) => !/^[0-9a-f]{64}$/.test(sum) || !rest.startsWith(" -c -") || text[n].split(file).length < 3)));

// The checkup can only watch versions that are listed, so every one used must be in TOOLS.
const all = Object.keys(INSTALLS).map((n) => text[n]).join("\n");
const used = [...all.matchAll(/github\.com\/([\w.-]+\/[\w.-]+)\/releases\/(?:download|tag)\/v?([\d.]+)/g)].map(([, repo, version]) => ({ repo, version }));
check("every fixed download is watched by the checkup", [...new Set(used.filter((u) => !TOOLS.some((t) => t.repo === u.repo && t.version === u.version)).map((u) => `${u.repo} ${u.version}`))]);
check("every watched version is in a guide", TOOLS.filter((t) => !all.includes(t.version)).map((t) => t.repo ?? t.pypi ?? t.version));

// Names that don't belong to the tool's author, that nobody has registered, or that give a long outdated version.
const UNSAFE = /\b(?:pip3?|pipx)\s+install\s[^`\n]*(?<![\w.\/-])(aleapp|ileapp|cobalt-strike-parser|frida-ios-dump|graphql-cop|kubiscan|nosqli|nosqlmap|pyusn|sstimap|xlmdeobfuscator|zsteg|pdf-parser|roadtools[-_]auth|jwt[-_]tool|trufflehog|binwalk|prefetch|pinecone-client|[tT]he[hH]arvester)(?![\w.\/-])/;
const unsafe = [];
for (const n of await readdir(new URL("public/skills", root))) if (UNSAFE.test(await read(n))) unsafe.push(n);
check("no guide installs an unsafe package name", unsafe);

// Faults found when every guide was checked on December 19, 2026.
const FAULTS = {
  "no guide uses the retired AzureAD or MSOnline commands": /\b(?:Connect-AzureAD|(?:Set|Revoke|Remove)-AzureAD(?:User|Service)\w*|Connect-MsolService|Set-MsolUser\w*)/,
  "no guide uses apt-key": /\bapt-key\s/,
  "no quoted Windows folder ends in a backslash before another option": /\.exe [^\n]*"[A-Za-z]:\\[^"\n]*\\"\s+-/,
  "no guide calls cloud commands that don't exist": /az security (?:secure-score list|jit-policy (?:create|initiate)|automation create |regulatory-compliance-standards update)|--schedule-frequency-details|macie2 create-findings-report|securityhub get-standards-control-associations/,
  "no guide uses Google Cloud commands that don't exist": /gcloud (?:dlp |endpoint-verification|alpha devices|beyondcorp app|apigee (?:security-actions|apis (?:list-deployments|security-reports))|scc settings|iap oauth-(?:brands|clients) create)|--condition-threshold-|--reauth-method|--basic-level-spec='\{|access-context-manager levels create \w+-/,
  "no guide uses tool options that were removed": /--gpp-passwords|scout suite (?:aws|azure|gcp)|--yara-rules|cosign attach sbom|rita show-|set_keys --/,
  "no guide uses admin commands that don't exist": /Reset-Krbtgt|-AutoUnlockEnabled|MailFolderRule|Get-MgServicePrincipalPasswordCredential/,
  "no guide uses Volatility plugins that don't exist": /windows\.(?:apihooks|clipboard|hollowfind|idt|moddump|yarascan)\b|\blinux\.info\b|yarascan\.YaraScan[^\n]*--pid/,
  "no guide uses Wireshark fields that don't exist": /btle\.(?:master|slave)_bd_addr|btsmp\.auth_req|\bdns\.qr\b|x509sat\.utf8String/,
  "no Python example holds shell commands": /^[ \t]*```python\n(?:#[^\n]*\n)*python3? \S+\.py /m,
  "no Splunk search uses commands or options that don't exist": /\| ?addtotal\b|\| ?dedup [^|\n]*\bspan=/,
  "no Sigma rule uses the old pipe format": /^\s*condition: [^|\n]+\| (?:count|near|sum|min|max|avg)\b/m,
  "no guide puts Volatility options where they aren't accepted": /\bvol3? -f [^\n]*windows\.\w+[^\n]* --output csv|windows\.\w+ --pid \d+(?: --dump)? \\\n\s+-o /,
  "no Suricata rule uses Snort's Modbus options": /modbus_(?:func|unit_id):/,
  "no guide converts Sigma rules to a target that doesn't exist": /sigma convert -t elasticsearch/,
  "no guide uses Velociraptor artifacts that don't exist": /Windows\.KapeFiles\.Targets|Windows\.Detection\.Powershell\b|Linux\.Sys\.AuthLogs|watch_(?:directory|registry)\(/,
  "no QRadar search uses an offenses table": /\bFROM offenses\b/,
  "no Conftest command skips its policies": /conftest test (?:(?!namespace|\\$|`).)*$/m,
  "no access policy uses functions Cedar doesn't have": /\.(?:startswith|endsWith)\("[^"]*"\)\s*(?:\|\|)?\n\s*(?:context|\};)/,
  "no network rule looks for a DNS record type in the name": /dns[._]query; content:"\|00 (?:0a|10)\|"/,
  // Mistakes that were in more than one guide, corrected on December 26, 2026
  "no guide uses GitHub actions built for Node 20 or older": /uses: *(?:actions\/(?:checkout|setup-(?:node|python|go)|cache|upload-artifact|download-artifact)@v[1-4]\b|github\/codeql-action\/[\w-]+@v[123]\b)/,
  "no guide uses a version of the Trivy action that can change": /aquasecurity\/trivy-action@(?![0-9a-f]{40}\b)/,
  "no workflow gives tfsec's action a soft_fail": /tfsec-action@[^\n]*\n(?:(?!\s*- )[^\n]*\n)*?\s*soft_fail:/,
  "no guide turns off the check for public S3 buckets": /skip-check[^\n]*CKV2_AWS_6|^\s*- CKV2_AWS_6\b/m,
  "no Sigma rule uses tags or dates that Sigma rejects": /^\s*- attack\.(?:[a-z]+_[a-z_]+|defense-evasion)\s*$|^date: \d{4}\//m,
  "no guide uses the old Sigma converter": /`sigmac`|\bsigmac or\b|with sigmac\b/,
  "no guide uses the old Docker Bench image": /^\s*docker\/docker-bench-security\s*$|docker (?:run|pull)[^\n]*\bdocker\/docker-bench-security\b/m,
  "no guide uses Docker Content Trust": /^\s*(?:export )?DOCKER_CONTENT_TRUST=1|^\s*docker trust /m,
  "no guide calls TheHive open source": /\*\*TheHive[^*\n]*\*\*: *Open-source/,
  "no guide installs a 42Crunch package that isn't 42Crunch's": /npm (?:install|i) [^\n]*@42crunch\//,
};
const guides = await Promise.all((await readdir(new URL("public/skills", root))).map(async (n) => [n, await read(n)]));
// Guides outside the defensive library that still have a known fault.
const KNOWN = { "no guide puts Volatility options where they aren't accepted": ["extracting-credentials-from-memory-dump"], "no Sigma rule uses the old pipe format": ["exploiting-zerologon-vulnerability-cve-2020-1472"] };
for (const [name, fault] of Object.entries(FAULTS)) check(name, guides.filter(([n, t]) => fault.test(t) && !KNOWN[name]?.includes(n)).map(([n]) => n));
check("every code block is closed", guides.filter(([, t]) => (t.match(/^[ \t]*```/gm) ?? []).length % 2).map(([n]) => n));

console.log(`\n${pass} passed, ${fail} failed`);
process.exitCode = fail ? 1 : 0;

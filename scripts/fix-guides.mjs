// Corrections to the original library's guides. Runs at the start of
// `npm run build:pages`, so copying in a newer library can't undo them.
// Running it again changes nothing. It stops if a line it corrects has moved or
// changed, so someone can check whether the original was fixed.
//
// Each corrected guide gets a note at the top, as the Apache license asks.
import { readFile, writeFile } from "node:fs/promises";
import { INSTALLS, INSTALLS_DATE, INSTALLS_MORE, INSTALLS_WHAT } from "./corrections/install.mjs";
import { AUDIT, AUDIT_DATE, AUDIT_HELPERS } from "./corrections/audit.mjs";
import { DIRECTORY, DIRECTORY_DATE } from "./corrections/directory.mjs";
import { FEATURED, FEATURED_DATE } from "./corrections/featured.mjs";
import { LOCAL, LOCAL_DATE } from "./corrections/local.mjs";
import { SAME, SAME_DATE } from "./corrections/same-mistakes.mjs";
import { SECOND, SECOND_DATE } from "./corrections/second-audit.mjs";

const CHANGED = "December 18, 2026";
// Guides corrected after that date.
const CHANGED_LATER = {
  "building-vulnerability-aging-and-sla-tracking": "December 19, 2026",
  "performing-cve-prioritization-with-kev-catalog": "December 19, 2026",
};

// CISA cancelled BOD 22-01 on June 10, 2026. These guides link to original helper files that still use it.
const BOD = "https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk";
const OLD_DEADLINE_HELPERS = ["implementing-vulnerability-sla-breach-alerting", "triaging-vulnerabilities-with-ssvc-framework"];
// The version of the original library these guides came from.
export const COMMIT = "87435c9b130524649ac81fbc06a886d074600ba5";
const NOTE = "> **Note from risks.dev:**";

// Puts a warning under the heading of a step that can disrupt real systems.
const ADDED = "added approval warnings to steps that can disrupt real systems or alert people";
const warn = (heading, text) => [`${heading}\n`, `${heading}\n\n> **Get approval first.** ${text}\n\n`];
const ASK = "List exactly what will be affected, and wait for a clear yes from the person responsible before running anything here.";

// guide: [what changed, [original text, corrected text], ...]
export const FIXES = {
  "analyzing-command-and-control-communication": [
    "replaced the CobaltStrikeParser install and example, which used a package name the tool's author doesn't own",
    [
      `python3 << 'PYEOF'
# Using CobaltStrikeParser (pip install cobalt-strike-parser)
from cobalt_strike_parser import BeaconConfig

try:
    config = BeaconConfig.from_file("suspect.exe")
    print("Cobalt Strike Beacon Configuration:")
    for key, value in config.items():
        print(f"  {key}: {value}")
except Exception as e:
    print(f"Not a Cobalt Strike beacon or parse error: {e}")
PYEOF`,
      `# CobaltStrikeParser is a script, not a PyPI package
git clone https://github.com/Sentinel-One/CobaltStrikeParser.git
python3 -m pip install -r CobaltStrikeParser/requirements.txt
python3 CobaltStrikeParser/parse_beacon_config.py --json suspect.exe`,
    ],
  ],
  "analyzing-macro-malware-in-office-documents": [
    "corrected the XLMMacroDeobfuscator package name",
    ["(pip install xlmdeobfuscator)", "(pip install XLMMacroDeobfuscator)"],
  ],
  "analyzing-pdf-malware-with-pdfid": [
    "corrected how to get pdf-parser, which isn't on PyPI",
    [
      "(`pip install pdfid pdf-parser`)",
      "(`pip install pdfid`; pdf-parser isn't on PyPI, so download `pdf-parser.py` from https://github.com/DidierStevens/DidierStevensSuite and run it as `python3 pdf-parser.py` where this guide says `pdf-parser`)",
    ],
  ],
  "analyzing-slack-space-and-file-system-artifacts": [
    "removed an install command for a package that the script doesn't use",
    ["# Python USN Journal parsing\npip install pyusn\n", "# Python USN Journal parsing (standard library only)\n"],
  ],
  "attacking-oauth-with-device-code-phishing": [
    "corrected the ROADtools package names",
    [
      "pip install roadtools roadtools_auth\n  # roadtx (ROADtools Token eXchange) ships in roadtools_auth\n",
      "pip install roadrecon roadtx\n",
    ],
  ],
  "auditing-kubernetes-cluster-rbac": [
    "corrected the KubiScan install and options",
    [
      "- KubiScan installed (`pip install kubiscan`)",
      "- KubiScan, run from its repository: `git clone https://github.com/cyberark/KubiScan.git`, then `pip install -r KubiScan/requirements.txt`",
    ],
    ["python3 -m kubiscan -rroles   # List risky Roles", "python3 KubiScan/KubiScan.py -rr       # List risky Roles"],
    ["python3 -m kubiscan -rcr      # List", "python3 KubiScan/KubiScan.py -rcr      # List"],
    ["python3 -m kubiscan -rrb      # List", "python3 KubiScan/KubiScan.py -rb       # List"],
    ["python3 -m kubiscan -rcrb     # List", "python3 KubiScan/KubiScan.py -rcb      # List"],
    [
      "# Find risky service accounts\npython3 -m kubiscan -rs       # Risky service accounts",
      "# Find risky subjects (users, groups and service accounts)\npython3 KubiScan/KubiScan.py -rs       # Risky subjects",
    ],
    ["python3 -m kubiscan -rp       # Risky pods", "python3 KubiScan/KubiScan.py -rp       # Risky pods"],
    [
      "# Check for privilege escalation paths\npython3 -m kubiscan -pe       # Privilege escalation vectors",
      "# Find privileged pods\npython3 KubiScan/KubiScan.py -pp       # Privileged pods",
    ],
    ["python3 -m kubiscan -a        # All checks", "python3 KubiScan/KubiScan.py -a        # All checks"],
  ],
  "auditing-foundry-smart-contract-security": [
    "marked Aderyn as retired, because its makers withdrew it",
    [
      "- **Aderyn** (recommended): `cargo install aderyn` (or `npm i -g @cyfrin/aderyn`)",
      "- **Aderyn** (retired: its makers no longer offer or support an installer, so use it only if you already have it)",
    ],
    ["# Aderyn — Cyfrin Rust analyzer, complementary detectors\n", "# Aderyn (retired): skip this unless you already have it\n"],
  ],
  "building-vulnerability-aging-and-sla-tracking": [
    "replaced deadlines from BOD 22-01, which CISA cancelled on June 10, 2026, with the current BOD 26-04 ones",
    ["| 14 days | 48 hours | BOD 22-01 due date |", "| 14 days | 48 hours | KEV due date (3 or 14 days) |"],
    ["| 30 days | 7 days | 14 days |", "| 30 days | 7 days | KEV due date (3 or 14 days) |"],
    ["| 60 days | 30 days | N/A |", "| 60 days | 30 days | KEV due date (3 or 14 days) |"],
    ["| 90 days | 60 days | N/A |", "| 90 days | 60 days | KEV due date (3 or 14 days) |"],
    ["### Adaptive SLA Modifiers\n", `The KEV column follows [CISA BOD 26-04](${BOD}), which is binding on US federal civilian agencies and a useful guide for everyone else. It doesn't use CVSS severity: a KEV-listed vulnerability is due in 3 or 14 calendar days, depending on whether the asset is publicly exposed, whether attacks can be automated, and whether the attacker gains total or partial control.\n\n### Adaptive SLA Modifiers\n`],
  ],
  "detecting-compromised-cloud-credentials": [
    ADDED,
    warn("### Step 5: Respond to Confirmed Credential Compromise", `These commands disable access keys, sign people out, force password resets and delete service account keys. They can lock out staff and stop running apps. The role trust policy command replaces the whole policy, so save the current one first. Deleted keys can't be restored. ${ASK}`),
    ["5. Immediately deactivate all access keys", "5. With approval, immediately deactivate all access keys"],
  ],
  "detecting-misconfigured-azure-storage": [
    "added approval warnings, and moved the replacement for public access ahead of turning it off",
    [
      "5. Immediately set `allowBlobPublicAccess` to `false` on the storage account\n",
      "5. If any content is meant to be public, set up Azure CDN or Front Door for it and check that it works\n6. **Get approval first:** name the storage account and the apps that use it, and wait for a clear yes. Then set `allowBlobPublicAccess` to `false`. If secrets are exposed right now, ask for an urgent decision instead of waiting for step 5\n",
    ],
    ["6. Rotate any exposed credentials", "7. Rotate any exposed credentials"],
    ["7. Enable network ACLs restricting access to the application VNet\n8. Configure Azure CDN or Front Door for legitimate public content delivery", "8. With approval, enable network ACLs restricting access to the application VNet"],
  ],
  "eradicating-malware-from-infected-systems": [
    ADDED,
    warn("### Step 3: Remove Malware Files and Artifacts", `These commands permanently delete files, scheduled tasks, services and registry entries. \`crontab -r\` deletes all of the user's scheduled jobs, not only the malicious ones, so save a copy with \`crontab -l\` and edit out single entries instead. Finish forensic imaging first. ${ASK}`),
    warn("### Step 4: Reset Compromised Credentials", `Some of these commands reach far beyond the infected systems: as written, they reset every managed service account and sign out every Azure AD user. Narrow them to the accounts you know are affected. Don't run this block in one go: the two KRBTGT resets must be at least 12 hours apart, or sign-ins can fail across the domain. ${ASK}`),
    warn("### Step 5: Patch Vulnerability Used for Initial Access", `These commands update software and can restart the computer straight away (\`-AutoReboot\`). ${ASK}`),
  ],
  "exploiting-nosql-injection-vulnerabilities": [
    "corrected the NoSQLMap and nosqli installs",
    [
      "(`pip install nosqlmap` or from GitHub)",
      "from https://github.com/codingo/NoSQLMap (it isn't on PyPI)",
    ],
    [
      "# Alternative: use nosqli scanner\npip install nosqli\n",
      "# Alternative: use nosqli scanner (a Go program, not a pip package)\n# Download it from https://github.com/Charlie-belmer/nosqli/releases\n",
    ],
  ],
  "exploiting-template-injection-vulnerabilities": [
    "corrected the SSTImap install",
    [
      "(`pip install sstimap`)",
      "(`git clone https://github.com/vladko312/SSTImap.git`, then `pip install -r SSTImap/requirements.txt`)",
    ],
    ['sstimap -u "https://target.example.com/page?name=test"\n', 'python3 SSTImap/sstimap.py -u "https://target.example.com/page?name=test"\n'],
    ['sstimap -u "https://target.example.com/page?name=test" --os-shell', 'python3 SSTImap/sstimap.py -u "https://target.example.com/page?name=test" --os-shell'],
  ],
  "hardening-docker-containers-for-production": [
    "corrected the example Dockerfile and health check so the container can start",
    // This correction first used Debian 12, whose distroless images no longer get updates
    (text) => text
      .replace("RUN pip install --no-cache-dir --user -r requirements.txt\n", "# Install where the non-root user can read the packages\nRUN pip install --no-cache-dir --target /app/deps -r requirements.txt\nCOPY app.py .\n")
      .replace(/(?:# Python must match the final image: Debian 12 distroless has 3\.11\n)?FROM python:(?:3\.12-slim|3\.11-slim-bookworm)@sha256:abc123/, "# Python must match the final image: Debian 13 distroless has 3.13\nFROM python:3.13-slim-trixie@sha256:abc123"),
    ["COPY --from=builder /root/.local /root/.local\nCOPY --from=builder /app /app\n\nWORKDIR /app\n", "COPY --from=builder /app /app\n\nWORKDIR /app\nENV PYTHONPATH=/app/deps\n"],
    ["# Create non-root user\n", "# Run as a non-root user\n"],
    [
      'ENTRYPOINT ["python", "app.py"]',
      `# Distroless images have no shell or curl, so check health with Python
HEALTHCHECK --interval=30s --timeout=10s --retries=3 CMD ["python3", "-c", "import urllib.request; urllib.request.urlopen('http://localhost:8080/health', timeout=5)"]

ENTRYPOINT ["python3", "app.py"]`,
    ],
    [
      '  --health-cmd "curl -f http://localhost:8080/health || exit 1" \\\n  --health-interval 30s \\\n  --health-timeout 10s \\\n  --health-retries 3 \\\n',
      "",
    ],
  ],
  "implementing-honeypot-for-ransomware-detection": [
    ADDED,
    warn("### Step 5: Integrate Alerts with SIEM and Automated Response", "Once running, this script cuts computers off from the network by itself, with nobody checking each time. A backup job or a curious user can set off a canary file. Before turning it on, get a clear yes from the people who own the network, list the systems it must never isolate, agree how to undo an isolation, and run it in alert-only mode first."),
  ],
  "implementing-siem-correlation-rules-for-apt": [
    ADDED,
    ["5. Deploy correlation searches to Splunk ES via the REST API.\n6. Run the agent to generate and install correlation rules,", "5. **Get approval first:** steps 5 and 6 add rules to a live Splunk system, which can slow it down or flood the team with alerts. List the rules, and wait for a clear yes from the Splunk owner. Then deploy correlation searches to Splunk ES via the REST API.\n6. With the same approval, run the agent to generate and install correlation rules,"],
  ],
  "implementing-soar-automation-with-phantom": [
    ADDED,
    warn("### Step 2: Build Phishing Triage Playbook", "This example blocks addresses on the firewall and isolates computers by itself, with nobody checking each time. Before turning it on, add the approval gate from Step 4 to every block and quarantine action, test it on sample events, and get a clear yes from the people who own the firewall and the computers."),
  ],
  "performing-cloud-forensics-investigation": [
    ADDED,
    [
      "# Isolate the instance (replace security group with forensic isolation SG)\n",
      "# GET APPROVAL FIRST: this cuts the server off from the network, so anything\n# that depends on it stops working. Name the instance and what uses it, and\n# wait for a clear yes. The security groups saved above let you undo it.\n# Isolate the instance (replace security group with forensic isolation SG)\n",
    ],
  ],
  "performing-cve-prioritization-with-kev-catalog": [
    "replaced deadlines from BOD 22-01, which CISA cancelled on June 10, 2026, with the current BOD 26-04 ones",
    ["  BOD 22-01 deadlines. Use when", "  BOD 26-04 deadlines. Use when"],
    ["- bod-22-01\n", "- bod-26-04\n"],
    ["established through Binding Operational Directive (BOD) 22-01, is a living list", "established in 2021 through Binding Operational Directive (BOD) 22-01 and now governed by BOD 26-04, is a living list"],
    ["- **Due Date**: Deadline for federal agencies (FCEB) to remediate\n", "- **Due Date**: Deadline for federal agencies (FCEB) to remediate\n- **Forensic Triage**: Whether BOD 26-04 also requires checking the asset for signs of compromise\n"],
    [
      "### BOD 22-01 Remediation Timelines\n| CVE Publication Date | Remediation Deadline |\n|----------------------|---------------------|\n| 2021 or later | 2 weeks from KEV listing |\n| Before 2021 | 6 months from KEV listing |\n",
      `### BOD 26-04 Remediation Timelines

[BOD 26-04](${BOD}) replaced BOD 22-01 on June 10, 2026. The CVE's publication year no longer matters. Days are calendar days.

| Publicly Exposed | In KEV | Automatable | Technical Impact | Remediation Deadline |
|------------------|--------|-------------|------------------|----------------------|
| Yes | Yes | Yes | Total | 3 days and forensic triage |
| Yes | Yes | Yes | Partial | 3 days |
| Yes | Yes | No | Total | 3 days and forensic triage |
| Yes | Yes | No | Partial | 14 days |
| Yes | No | Yes | Total | 3 days |
| Yes | No | Yes | Partial | 14 days |
| Yes | No | No | Total | 14 days |
| Yes | No | No | Partial | 60 days |
| No | Yes | Yes | Total | 3 days and forensic triage |
| No | Yes | Yes | Partial | 14 days |
| No | Yes | No | Total | 14 days |
| No | Yes | No | Partial | 14 days |
| No | No | Yes | Total | 60 days |
| No | No | Yes | Partial | 60 days |
| No | No | No | Total or partial | Fix on system upgrade |

The clock starts when CISA adds the CVE to the KEV catalog or when the agency finds it on an asset and reports it to the CDM dashboard, whichever comes first. The catalog's due date is CISA's calculation; the deadline for a given asset depends on whether that asset is publicly exposed. The directive is binding on US federal civilian agencies only.
`,
    ],
  ],
  "performing-deception-technology-deployment": [
    ADDED,
    warn("### Step 5: Integrate Deception Alerts with SIEM/SOAR", "The automated response below isolates computers and blocks addresses by itself. A scanner, a backup job or a curious employee can also set off a decoy. Before turning it on, get a clear yes from the people who own the network, list the systems it must never isolate, agree how to undo it, and run it in alert-only mode first."),
    ['"""Auto-response for deception alerts — high confidence, no approval needed"""', '"""Auto-response for deception alerts. Turn on only after the owners approve automatic isolation."""'],
  ],
  "performing-graphql-security-assessment": [
    "corrected the graphql-cop install",
    [
      "(`pip install graphql-cop`)",
      "(`git clone https://github.com/dolevf/graphql-cop.git`, then `pip install -r graphql-cop/requirements.txt`)",
    ],
  ],
  "performing-mobile-device-forensics-with-cellebrite": [
    "corrected the ALEAPP and iLEAPP installs",
    [
      "pip install aleapp    # Android Logs Events And Protobuf Parser\npip install ileapp    # iOS Logs Events And Properties Parser\n",
      "# ALEAPP and iLEAPP aren't on PyPI: run them from their repositories\ngit clone https://github.com/abrignoni/ALEAPP.git  # Android Logs Events And Protobuf Parser\npip install -r ALEAPP/requirements.txt\ngit clone https://github.com/abrignoni/iLEAPP.git  # iOS Logs Events And Properties Parser\npip install -r iLEAPP/requirements.txt\n",
    ],
    ["python3 -m aleapp \\", "python3 ALEAPP/aleapp.py \\"],
    ["python3 -m ileapp \\", "python3 iLEAPP/ileapp.py \\"],
  ],
  "performing-steganography-detection": [
    "removed the pip command for zsteg, which is a Ruby gem",
    ["pip install zsteg\n", ""],
  ],
  "reverse-engineering-ios-app-with-frida": [
    "corrected the frida-ios-dump install",
    [
      "pip install frida-ios-dump\ndump.py com.target.app\n",
      "# frida-ios-dump is a script, not a PyPI package\ngit clone https://github.com/AloneMonkey/frida-ios-dump.git\n(cd frida-ios-dump && python3 -m pip install -r requirements.txt && npm install && python3 dump.py com.target.app)\n",
    ],
  ],
  "triaging-security-incident-with-ir-playbook": [
    ADDED,
    [
      "# Acknowledge alert in SIEM to prevent duplicate triage\n",
      "# GET APPROVAL FIRST: this tells the rest of the team that someone is handling\n# the alert. Only run it when a named person has agreed to take it.\n# Acknowledge alert in SIEM to prevent duplicate triage\n",
    ],
    warn("### Step 5: Select and Initiate Playbook", "The last command creates a case that the whole team can see. Show the title, severity and affected systems, and wait for a clear yes before creating it."),
    warn("### Step 6: Assign Response Team", "The second command pages people, possibly waking them up. Show who will be paged, the severity and the message, and wait for a clear yes before sending it. Replace every example value first."),
  ],
  "testing-jwt-token-security": [
    "corrected the jwt_tool install",
    [
      "(`pip install jwt_tool` or `git clone https://github.com/ticarpi/jwt_tool.git`)",
      "(`git clone https://github.com/ticarpi/jwt_tool.git`, then `pip install -r jwt_tool/requirements.txt`)",
    ],
  ],
};

for (const [name, edits] of Object.entries(INSTALLS)) {
  const [what, ...earlier] = FIXES[name] ?? [];
  FIXES[name] = [[what, INSTALLS_MORE[name], INSTALLS_WHAT].filter(Boolean).join("; "), ...earlier, ...edits];
  CHANGED_LATER[name] = INSTALLS_DATE;
}

// Oldest first, so each guide's note carries the date of its latest change.
for (const [date, fixes] of [[AUDIT_DATE, AUDIT], [LOCAL_DATE, LOCAL], [DIRECTORY_DATE, DIRECTORY], [SECOND_DATE, SECOND], [FEATURED_DATE, FEATURED], [SAME_DATE, SAME]]) {
  for (const [name, [why, ...edits]] of Object.entries(fixes)) {
    const [what, ...earlier] = FIXES[name] ?? [];
    FIXES[name] = [[what, why].filter(Boolean).join("; "), ...earlier, ...edits];
    CHANGED_LATER[name] = date;
  }
}

// Guides whose text points to helper files that only the original library has.
export const HELPERS = [
  "achieving-cmmc-level-2-compliance",
  "analyzing-cloud-storage-access-patterns",
  "analyzing-malicious-url-with-urlscan",
  "analyzing-network-flow-data-with-netflow",
  "analyzing-powershell-script-block-logging",
  "analyzing-threat-landscape-with-misp",
  "analyzing-web-server-logs-for-intrusion",
  "auditing-foundry-smart-contract-security",
  "building-vulnerability-exception-tracking-system",
  "conducting-cyber-risk-assessment-with-nist-800-30",
  "conducting-gdpr-compliance-assessment",
  "defending-llms-with-guardrails",
  "deploying-cloud-deception-with-decoy-resources",
  "designing-adversary-engagement-with-mitre-engage",
  "detecting-dependency-confusion",
  "detecting-fileless-malware-techniques",
  "detecting-malicious-npm-packages",
  "detecting-secure-boot-bypass",
  "detecting-spearphishing-with-email-gateway",
  "detecting-sql-injection-via-waf-logs",
  "detecting-typosquatting-packages",
  "emulating-cloud-attacks-with-stratus-red-team",
  "enumerating-cloud-with-cloudfox",
  "executing-nist-rmf-authorization-to-operate",
  "exploiting-aws-with-pacu",
  "hunting-saas-sso-token-abuse",
  "implementing-anti-phishing-training-program",
  "implementing-canary-tokens-for-network-intrusion",
  "implementing-dmarc-dkim-spf-email-security",
  "implementing-hipaa-security-rule-safeguards",
  "implementing-log-integrity-with-blockchain",
  "implementing-network-traffic-analysis-with-arkime",
  "implementing-siem-correlation-rules-for-apt",
  "implementing-syslog-centralization-with-rsyslog",
  "implementing-vulnerability-sla-breach-alerting",
  "managing-third-party-vendor-risk",
  "operationalizing-misp-threat-feeds",
  "performing-post-quantum-cryptography-migration",
  "performing-red-team-phishing-with-gophish",
  "performing-ssrf-vulnerability-exploitation",
  "triaging-vulnerabilities-with-ssvc-framework",
  "validating-tpm-measured-boot-attestation",
  ...AUDIT_HELPERS,
];

const count = (text, part) => text.split(part).length - 1;

export function fixGuide(name, raw) {
  let text = raw.replace(/\r\n/g, "\n");
  const noted = text.includes(NOTE);
  // Take out the old note, so a guide can be corrected again later.
  if (noted) text = text.replace(/\n> \*\*Note from risks\.dev:\*\*[^\n]*\n/, "");
  const [what, ...edits] = FIXES[name] ?? [];
  for (const edit of edits) {
    // An edit can also be a function, which must change nothing the second time.
    if (typeof edit === "function") {
      text = edit(text);
      continue;
    }
    const [from, to, everywhere] = edit;
    if (noted && (to && !everywhere ? text.includes(to) : !text.includes(from))) continue; // already corrected
    if (everywhere ? !text.includes(from) : count(text, from) !== 1) throw new Error(`${name}: expected this text${everywhere ? "" : " once"}, so check the original: ${from.slice(0, 80)}`);
    text = everywhere ? text.replaceAll(from, () => to) : text.replace(from, () => to);
  }
  const notes = [];
  if (what) notes.push(`We changed this guide on ${CHANGED_LATER[name] ?? CHANGED}: ${what}.`);
  if (HELPERS.includes(name)) {
    // The website's guide page links to them. The text an AI app reads doesn't send it to another site.
    notes.push(`${what ? "It" : "This guide"} mentions helper files that aren't included here.`);
  }
  if (OLD_DEADLINE_HELPERS.includes(name)) {
    notes.push(`Copies of those files still cite BOD 22-01, a US government patching rule that was cancelled on June 10, 2026. Use [BOD 26-04](${BOD}) instead.`);
  }
  // Under the title, or under the header block when a guide has no title.
  const head = text.match(/^---\n[^]*?\n---\n+(?:# .+\n)?/)?.[0];
  if (!head) throw new Error(`${name}: no header block to put the note under`);
  const fixed = `${head.trimEnd()}\n\n${NOTE} ${notes.join(" ")}\n\n${text.slice(head.length).trimStart()}`;
  return fixed === raw.replace(/\r\n/g, "\n") ? raw : fixed;
}

export async function fixGuides(root) {
  let changed = 0;
  for (const name of new Set([...Object.keys(FIXES), ...HELPERS])) {
    const file = new URL(`public/skills/${name}/SKILL.md`, root);
    const raw = await readFile(file, "utf8");
    const fixed = fixGuide(name, raw);
    if (fixed === raw) continue;
    await writeFile(file, raw.includes("\r\n") ? fixed.replace(/\n/g, "\r\n") : fixed);
    changed++;
  }
  return changed;
}

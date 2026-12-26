// Corrections from checking the guides against Anthropic's connector directory
// rules on December 25, 2026. Used by ../fix-guides.mjs, which describes the format.
export const DIRECTORY_DATE = "December 25, 2026";

const r = String.raw;

// The only guides that are about attacking, protecting or using AI, so the only
// ones that keep MITRE ATLAS and NIST AI RMF IDs.
export const AI_GUIDES = [
  "assessing-vector-and-embedding-weaknesses",
  "auditing-mcp-servers-for-tool-poisoning",
  "continuous-llm-red-teaming-with-promptfoo",
  "defending-llms-with-guardrails",
  "detecting-ai-model-prompt-injection-attacks",
  "detecting-business-email-compromise-with-ai",
  "detecting-data-and-model-poisoning",
  "detecting-deepfake-audio-in-vishing-attacks",
  "detecting-indirect-prompt-injection",
  "detecting-model-extraction-attacks",
  "implementing-llm-guardrails-for-security",
  "monitoring-ai-agent-activity-with-opentelemetry",
  "orchestrating-llm-attacks-with-pyrit",
  "performing-ai-driven-osint-correlation",
  "red-teaming-llms-with-garak",
  "securing-agentic-ai-tool-invocation",
  "testing-for-system-prompt-leakage",
  "testing-prompt-injection-in-rag-pipelines",
  "vetting-ai-agent-skills",
];

// The original library also gave these guides IDs for attacks on AI, seemingly
// because of letters inside ordinary words, such as "rag" in "storage".
const NOT_ABOUT_AI = [
  "analyzing-certificate-transparency-for-phishing",
  "analyzing-cloud-storage-access-patterns",
  "analyzing-dns-logs-for-exfiltration",
  "analyzing-email-headers-for-phishing-investigation",
  "analyzing-indicators-of-compromise",
  "analyzing-ios-app-security-with-objection",
  "analyzing-macro-malware-in-office-documents",
  "analyzing-malicious-url-with-urlscan",
  "analyzing-outlook-pst-for-email-forensics",
  "analyzing-powershell-empire-artifacts",
  "analyzing-sbom-for-supply-chain-vulnerabilities",
  "analyzing-security-logs-with-splunk",
  "analyzing-supply-chain-malware-artifacts",
  "analyzing-threat-actor-ttps-with-mitre-navigator",
  "analyzing-tls-certificate-transparency-logs",
  "analyzing-typosquatting-domains-with-dnstwist",
  "auditing-cloud-with-cis-benchmarks",
  "building-cloud-siem-with-sentinel",
  "building-identity-governance-lifecycle-process",
  "building-red-team-c2-infrastructure-with-havoc",
  "building-soc-metrics-and-kpi-tracking",
  "conducting-cloud-penetration-testing",
  "conducting-mobile-app-penetration-test",
  "conducting-social-engineering-penetration-test",
  "conducting-social-engineering-pretext-call",
  "configuring-hsm-for-key-storage",
  "deploying-cloudflare-access-for-zero-trust",
  "deploying-edr-agent-with-crowdstrike",
  "deploying-palo-alto-prisma-access-zero-trust",
  "detecting-anomalies-in-industrial-control-systems",
  "detecting-anomalous-authentication-patterns",
  "detecting-attacks-on-scada-systems",
  "detecting-azure-storage-account-misconfigurations",
  "detecting-business-email-compromise",
  "detecting-dnp3-protocol-anomalies",
  "detecting-misconfigured-azure-storage",
  "detecting-modbus-protocol-anomalies",
  "detecting-ntlm-relay-with-event-correlation",
  "detecting-qr-code-phishing-with-email-security",
  "detecting-supply-chain-attacks-in-ci-cd",
  "exploiting-insecure-data-storage-in-mobile",
  "extracting-config-from-agent-tesla-rat",
  "hunting-for-data-exfiltration-indicators",
  "implementing-api-key-security-controls",
  "implementing-aws-macie-for-data-classification",
  "implementing-azure-defender-for-cloud",
  "implementing-cisa-zero-trust-maturity-model",
  "implementing-cloud-dlp-for-data-protection",
  "implementing-dragos-platform-for-ot-monitoring",
  "implementing-ebpf-security-monitoring",
  "implementing-endpoint-detection-with-wazuh",
  "implementing-endpoint-dlp-controls",
  "implementing-fuzz-testing-in-cicd-with-aflplusplus",
  "implementing-gdpr-data-protection-controls",
  "implementing-hardware-security-key-authentication",
  "implementing-identity-verification-for-zero-trust",
  "implementing-immutable-backup-with-restic",
  "implementing-mitre-attack-coverage-mapping",
  "implementing-ot-network-traffic-analysis-with-nozomi",
  "implementing-passwordless-authentication-with-fido2",
  "implementing-policy-as-code-with-open-policy-agent",
  "implementing-ransomware-backup-strategy",
  "implementing-runtime-application-self-protection",
  "implementing-runtime-security-with-tetragon",
  "implementing-security-chaos-engineering",
  "implementing-security-monitoring-with-datadog",
  "implementing-siem-use-cases-for-detection",
  "implementing-threat-modeling-with-mitre-attack",
  "implementing-web-application-logging-with-modsecurity",
  "mapping-mitre-attack-techniques",
  "monitoring-darkweb-sources",
  "performing-agentless-vulnerability-scanning",
  "performing-clickjacking-attack-test",
  "performing-cloud-storage-forensic-acquisition",
  "performing-cve-prioritization-with-kev-catalog",
  "performing-fuzzing-with-aflplusplus",
  "performing-gcp-penetration-testing-with-gcpbucketbrute",
  "performing-gcp-security-assessment-with-forseti",
  "performing-hardware-security-module-integration",
  "performing-ics-asset-discovery-with-claroty",
  "performing-purple-team-atomic-testing",
  "performing-thick-client-application-penetration-test",
  "performing-threat-emulation-with-atomic-red-team",
  "performing-threat-hunting-with-elastic-siem",
  "performing-threat-modeling-with-owasp-threat-dragon",
  "recovering-deleted-files-with-photorec",
  "securing-azure-with-microsoft-defender",
  "testing-for-sensitive-data-exposure",
];
const dropAiLabels = (text) =>
  text.replace(/^---\n[^]*?\n---\n/, (head) => head.replace(/^(?:atlas_techniques|nist_ai_rmf):\n(?:- [^\n]*\n)+/gm, ""));

const ATTACK_STEPS = "removed sample attack steps, because this is a guide for defenders";
const dropDisclaimer = (text) => text.replace(/^> \*\*Authorized Testing Disclaimer\*\*:[^\n]*\n\n/m, "");

export const DIRECTORY = {
  "detecting-indirect-prompt-injection": ["wrote five invisible characters in a code sample as visible codes",
    ["\u200B\u200C\u200D\u2060\uFEFF", r`\u200b\u200c\u200d\u2060\ufeff`],
  ],
  "detecting-insider-threat-with-ueba": ["added a reminder to tell employees about monitoring",
    ["\n\n\n## When to Use\n", `

> **Tell people first.** This guide scores what individual people do. Before you start, have legal and HR confirm that employees have been told their work systems are monitored, limit who can see the scores, and have a person review an alert before anyone acts on it.

## When to Use
`],
  ],
  "detecting-ntlm-relay-with-event-correlation": ["removed a disclaimer about attack steps this guide doesn't have", dropDisclaimer],
  "hunting-for-dcom-lateral-movement": [ATTACK_STEPS, dropDisclaimer,
    (text) => text.replace(/\n```powershell\n# ATTACK SIMULATION[^]*?\n```\n/, ""),
  ],
  "implementing-continuous-security-validation-with-bas": [ATTACK_STEPS,
    (text) => text.replace(/\n\n  phases:\n[^]*?\n```\n/, `
\`\`\`

Use your platform's own ready-made simulation for each technique instead of writing attack steps yourself. Start with a small test group, and agree with operations on how to stop a run before you begin.
`),
  ],
  "performing-insider-threat-investigation": ["rewrote the evidence step around legal approval and notice to employees, and removed screen and keystroke recording",
    (text) => text.replace(/### Step 2: Collect Evidence Covertly\n[^]*?\*\*Log-Based Evidence \(non-intrusive\):\*\*\n/, `### Step 2: Collect Evidence Within the Approved Scope

Before collecting anything, have legal counsel and HR confirm in writing that:

- Employees have been told their work systems may be monitored, for example in a policy they accepted or a login notice
- Local law, employment contracts and any works council agreement allow each kind of evidence below
- Personal accounts, personal devices and private messages stay out of scope
- Only the investigation team can open the evidence, and there is a date for deleting what the case doesn't need

**Log-Based Evidence (start here):**
`),
    (text) => text.replace(/\n\*\*User Activity Monitoring \(requires legal approval\):\*\*\n(?:- [^\n]*\n)+/, `
This guide doesn't cover watching someone's screen or recording their keystrokes. Those need their own legal basis and clear notice to the people affected.
`),
    ["- Failing to check personal mobile devices that may have accessed corporate cloud services", "- Missing personal mobile devices in the company's own cloud access logs (check the logs, not the devices)"],
  ],
  "performing-web-application-vulnerability-triage": ["added a reminder to test only with permission",
    ["## Manual Validation Techniques\n", "## Manual Validation Techniques\n\nRun these checks only on applications you own or have written permission to test.\n"],
  ],
};

for (const name of NOT_ABOUT_AI) {
  const [what, ...edits] = DIRECTORY[name] ?? [];
  DIRECTORY[name] = [[what, "removed MITRE ATLAS and NIST AI RMF IDs, because this guide isn't about AI"].filter(Boolean).join("; "), ...edits, dropAiLabels];
}

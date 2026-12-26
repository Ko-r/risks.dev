// Corrections from the second audit, on December 26, 2026. Used by
// ../fix-guides.mjs, which describes the format. Every new address, ID and name
// was checked against its own maker's pages that day.
export const SECOND_DATE = "December 26, 2026";

const r = String.raw;
const all = (from, to) => [from, to, true];
const LINKS = "replaced or removed a reference link that no longer works";
const ATLAS = "updated MITRE ATLAS IDs and names that MITRE has replaced";
const SEE = "pointed to guides that exist here instead of ones that don't";
const KQL = "corrected a KQL query";
const KEY = "abuse.ch now needs a free key for this data, so the example sends one";
const WMIC = "replaced wmic, which Microsoft removed from Windows 11, with PowerShell";
const PCI = "updated the retired version 3.2.1 of PCI DSS to 4.0.1";

// abuse.ch turned off its open file exports on October 21, 2026.
const GET_KEY = "Free abuse.ch Auth-Key from https://auth.abuse.ch/";

export const SECOND = {
  // Queries. Checked with Microsoft's own parser against its published tables.
  "hunting-for-beaconing-with-frequency-analysis": [KQL,
    [r`| mv-apply Intervals on (
    extend NextTime = next(Intervals)`, r`| mv-apply Intervals to typeof(datetime) on (
    order by Intervals asc
    | extend NextTime = next(Intervals)`],
  ],
  "hunting-saas-sso-token-abuse": ["corrected three KQL queries (one read text as if it were structured data, one counted IP addresses instead of networks, one compared only a single address) and two Okta commands that curl rejects because of spaces in the address",
    [r`  curl -s -H "Authorization: SSWS $OKTA_API_TOKEN" \
    "https://<org>.okta.com/api/v1/logs?filter=eventType eq \"user.session.start\"&since=2026-06-01T00:00:00Z"
`, r`  curl -s -G -H "Authorization: SSWS $OKTA_API_TOKEN" \
    --data-urlencode 'filter=eventType eq "user.session.start"' \
    --data-urlencode "since=2026-06-01T00:00:00Z" "https://<org>.okta.com/api/v1/logs"
`],
    [r`curl -s -H "Authorization: SSWS $OKTA_API_TOKEN" \
  "https://<org>.okta.com/api/v1/logs?filter=eventType eq \"policy.evaluate_sign_on\"&since=2026-06-15T00:00:00Z" \
`, r`curl -s -G -H "Authorization: SSWS $OKTA_API_TOKEN" \
  --data-urlencode 'filter=eventType eq "policy.evaluate_sign_on"' \
  --data-urlencode "since=2026-06-15T00:00:00Z" "https://<org>.okta.com/api/v1/logs" \
`],
    ["Stitch interactive, non-interactive, and SP sign-ins for one session to see the full chain.", "Stitch interactive and non-interactive sign-ins for one session to see the full chain."],
    ["union SigninLogs, AADNonInteractiveUserSignInLogs\n", "union SigninLogs,\n      (AADNonInteractiveUserSignInLogs | extend LocationDetails = parse_json(LocationDetails))\n"],
    [r`| extend ASN = tostring(parse_json(tostring(NetworkLocationDetails))[0].networkType)
| summarize distinctIPs = dcount(IPAddress),
            ipset = make_set(IPAddress) by SessionId, UserPrincipalName
| where distinctIPs >= 2`, r`| where isnotempty(SessionId) and isnotempty(AutonomousSystemNumber)
| summarize distinctASNs = dcount(AutonomousSystemNumber), asns = make_set(AutonomousSystemNumber),
            ipset = make_set(IPAddress) by SessionId, UserPrincipalName
| where distinctASNs >= 2`],
    [r`AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(24h)
| where ResultType == 0
| extend asnOrg = tostring(parse_json(tostring(AutonomousSystemNumber)))
| where IPAddress in (toscalar(externaldata(ip:string)["<hosting-asn-iplist>"]))
| project TimeGenerated, UserPrincipalName, AppDisplayName, IPAddress`, r`let hostingASNs = dynamic(["<asn>", "<asn>"]);  // numbers of the hosting networks you want to watch
AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(24h)
| where ResultType == "0"
| where AutonomousSystemNumber in (hostingASNs)
| project TimeGenerated, UserPrincipalName, AppDisplayName, IPAddress, AutonomousSystemNumber`],
  ],
  "detecting-ntlm-relay-with-event-correlation": [`corrected the comments in the KQL queries, which stopped them from running; ${LINKS}`,
    all("\n-- Microsoft Sentinel KQL: ", "\n// Microsoft Sentinel KQL: "),
    ["\n-- Detects domain controller machine account", "\n// Detects domain controller machine account"],
    ["    - https://www.fox-it.com/nl-en/research-blog/detecting-and-hunting-for-the-petitpotam-ntlm-relay-attack/\n", ""],
  ],
  "hunting-for-dcom-lateral-movement": ["corrected the comments in the KQL queries, which stopped them from running, and explained the SysmonEvent name",
    ["-- Microsoft Sentinel KQL: DCOM Lateral Movement via MMC20.Application\n", "// Microsoft Sentinel KQL: DCOM Lateral Movement via MMC20.Application\n// SysmonEvent isn't a built-in table. Save your own Sysmon parser as a function with this name first.\n"],
    ["-- Microsoft Sentinel KQL: ShellWindows DCOM Lateral Movement\n", "// Microsoft Sentinel KQL: ShellWindows DCOM Lateral Movement\n// SysmonEvent is the same function as in the query above.\n"],
  ],

  // Threat feeds from abuse.ch
  "analyzing-indicators-of-compromise": [KEY,
    ["- AbuseIPDB API key for IP reputation checks\n", `- AbuseIPDB API key for IP reputation checks\n- ${GET_KEY} for MalwareBazaar lookups\n`],
    [r`    "https://mb-api.abuse.ch/api/v1/",
    data={"query": "get_info", "hash": sha256_hash}`, r`    "https://mb-api.abuse.ch/api/v1/",
    headers={"Auth-Key": "YOUR_KEY"},
    data={"query": "get_info", "hash": sha256_hash}`],
  ],
  "building-automated-malware-submission-pipeline": [KEY,
    ["- MalwareBazaar API access for known malware lookup\n", `- ${GET_KEY} for looking up known malware in MalwareBazaar\n`],
    [r`    def __init__(self, vt_api_key, mb_api_url="https://mb-api.abuse.ch/api/v1/"):
        self.vt_client = vt.Client(vt_api_key)
`, r`    def __init__(self, vt_api_key, mb_auth_key, mb_api_url="https://mb-api.abuse.ch/api/v1/"):
        self.vt_client = vt.Client(vt_api_key)
        self.mb_auth_key = mb_auth_key
`],
    [r`            self.mb_api_url,
            data={"query": "get_info", "hash": sha256}`, r`            self.mb_api_url,
            headers={"Auth-Key": self.mb_auth_key},
            data={"query": "get_info", "hash": sha256}`],
    [`MalwarePreScreener(config["vt_key"])`, `MalwarePreScreener(config["vt_key"], config["mb_auth_key"])`],
  ],
  "implementing-threat-intelligence-lifecycle-management": [KEY,
    ["- MISP or OpenCTI as threat intelligence platform\n", `- MISP or OpenCTI as threat intelligence platform\n- ${GET_KEY} for MalwareBazaar\n`],
    ["    def collect_abuse_ch(self):\n", "    def collect_abuse_ch(self, auth_key):\n"],
    [r`        resp = requests.post(url, data={"query": "get_recent", "selector": "time"}, timeout=30)`,
      r`        resp = requests.post(url, headers={"Auth-Key": auth_key},
                             data={"query": "get_recent", "selector": "time"}, timeout=30)`],
    ["pipeline.collect_abuse_ch()", `pipeline.collect_abuse_ch("YOUR_ABUSE_CH_KEY")`],
  ],
  "investigating-phishing-email-incident": [KEY,
    ["- URLScan.io and VirusTotal API keys\n", `- URLScan.io and VirusTotal API keys\n- ${GET_KEY} for MalwareBazaar lookups\n`],
    ["import hashlib\n\n# Calculate file hashes\n", "import hashlib\nimport requests\n\n# Calculate file hashes\n"],
    [r`# Submit to MalwareBazaar for lookup
response = requests.post(
    "https://mb-api.abuse.ch/api/v1/",
`, r`# Look the hash up in MalwareBazaar
response = requests.post(
    "https://mb-api.abuse.ch/api/v1/",
    headers={"Auth-Key": "YOUR_ABUSE_CH_KEY"},
`],
  ],
  "performing-ioc-enrichment-automation": [KEY,
    ["- API keys: VirusTotal (free or premium), AbuseIPDB, Shodan, URLScan.io, GreyNoise\n", "- API keys: VirusTotal (free or premium), AbuseIPDB, Shodan, URLScan.io, GreyNoise, and abuse.ch (free, https://auth.abuse.ch/) for MalwareBazaar\n"],
    [`        self.urlscan_key = config["urlscan_key"]\n`, `        self.urlscan_key = config["urlscan_key"]\n        self.abuse_ch_key = config["abuse_ch_key"]\n`],
    [r`                "https://mb-api.abuse.ch/api/v1/",
`, r`                "https://mb-api.abuse.ch/api/v1/",
                headers={"Auth-Key": self.abuse_ch_key},
`],
    [`    "urlscan_key": "YOUR_URLSCAN_KEY"\n`, `    "urlscan_key": "YOUR_URLSCAN_KEY",\n    "abuse_ch_key": "YOUR_ABUSE_CH_KEY"\n`],
  ],
  "building-threat-intelligence-feed-integration": ["abuse.ch turned off the open URLhaus download, so the example uses its API with a free key",
    ["| Abuse.ch URLhaus | CSV/JSON | URL, Domain | Every 5 min | Free |", "| Abuse.ch URLhaus | CSV/JSON | URL, Domain | Every 5 min | Free with Auth-Key |"],
    ["| Abuse.ch MalwareBazaar | JSON API | File Hash | Real-time | Free |", "| Abuse.ch MalwareBazaar | JSON API | File Hash | Real-time | Free with Auth-Key |"],
    [r`import requests
import csv
from io import StringIO

# Download URLhaus recent URLs
response = requests.get("https://urlhaus.abuse.ch/downloads/csv_recent/")
reader = csv.reader(StringIO(response.text), delimiter=',')

indicators = []
for row in reader:
    if row[0].startswith("#"):
        continue
    indicators.append({
        "id": row[0],
        "dateadded": row[1],
        "url": row[2],
        "url_status": row[3],
        "threat": row[5],
        "tags": row[6]
    })
`, r`import requests

# URLs added in the last 3 days, at most 1,000. Get a free Auth-Key at https://auth.abuse.ch/
response = requests.get(
    "https://urlhaus-api.abuse.ch/v1/urls/recent/",
    headers={"Auth-Key": "YOUR_ABUSE_CH_KEY"},
    timeout=30,
)
response.raise_for_status()

indicators = []
for entry in response.json().get("urls") or []:
    indicators.append({
        "id": entry["id"],
        "dateadded": entry["date_added"],
        "url": entry["url"],
        "url_status": entry["url_status"],
        "threat": entry["threat"],
        "tags": entry["tags"]
    })
`],
  ],
  "collecting-threat-intelligence-with-misp": ["abuse.ch turned off the open URLhaus download, so the feed address now needs a free key",
    ["# Add abuse.ch URLhaus feed\n", "# Add abuse.ch URLhaus feed (put in your free Auth-Key from https://auth.abuse.ch/)\n"],
    ["'url': 'https://urlhaus.abuse.ch/downloads/csv_recent/',", "'url': 'https://urlhaus-api.abuse.ch/v2/files/exports/YOUR-AUTH-KEY/recent.csv',"],
  ],
  "building-threat-feed-aggregation-with-misp": ["corrected the names of MISP's built-in feeds and the MalwareBazaar address, which now needs a free key",
    [r`        """Enable recommended default OSINT feeds."""
        recommended_feeds = [
            "CIRCL OSINT Feed",
            "Botvrij.eu - Indicators of Compromise",
            "abuse.ch URLhaus Host file",
            "abuse.ch Feodo Tracker",
            "abuse.ch SSL Blacklist",
            "malwaredomainlist",
            "CyberCure - IP Feed",
        ]`, r`        """Enable recommended default OSINT feeds."""
        # Names as in MISP's own list. Its URLhaus, ThreatFox and MalwareBazaar feeds
        # stopped working in October 2026: add those yourself, with an Auth-Key.
        recommended_feeds = [
            "CIRCL OSINT Feed",
            "The Botvrij.eu Data",
            "Feodo IP Blocklist",
            "abuse.ch SSL IPBL",
            "CyberCure - IP Feed",
        ]`],
    ["manager.add_custom_feed(\n    name=\"Abuse.ch MalwareBazaar Recent\",\n    url=\"https://bazaar.abuse.ch/export/csv/recent/\",\n",
      "# Put in your free Auth-Key from https://auth.abuse.ch/\nmanager.add_custom_feed(\n    name=\"Abuse.ch MalwareBazaar Recent\",\n    url=\"https://mb-api.abuse.ch/v2/files/exports/YOUR-AUTH-KEY/recent.csv\",\n"],
  ],
  "building-threat-intelligence-platform": ["removed two feed numbers that differ from one MISP server to the next",
    [r`            {"name": "abuse.ch URLhaus", "id": 5},
            {"name": "abuse.ch Feodo Tracker", "id": 6},
`, r`            # Add others with the ID your own MISP shows. URLhaus also needs a free
            # Auth-Key from https://auth.abuse.ch/ since October 2026.
`],
  ],
  "detecting-ransomware-precursors-in-network": ["abuse.ch now needs a free key for URLhaus and ThreatFox, so the commands use its API, and the lists no longer contain quotation marks",
    ["# Download and update ransomware C2 blocklists\n", "# Download and update ransomware C2 blocklists. Get a free abuse.ch Auth-Key at https://auth.abuse.ch/\nread -rs -p \"abuse.ch Auth-Key: \" ABUSE_CH_KEY\n\n"],
    ["  grep -v \"^#\" | cut -d, -f2 > /opt/threat-intel/feodo_ips.txt", "  grep -v \"^#\" | cut -d'\"' -f4 | grep -v \"^dst_ip$\" > /opt/threat-intel/feodo_ips.txt"],
    [r`# abuse.ch URLhaus (malware distribution URLs)
curl -s https://urlhaus.abuse.ch/downloads/csv_recent/ | \
  grep -v "^#" | cut -d, -f3 > /opt/threat-intel/urlhaus_urls.txt`, r`# abuse.ch URLhaus (malware distribution URLs from the last 3 days)
curl -s -H "Auth-Key: $ABUSE_CH_KEY" https://urlhaus-api.abuse.ch/v1/urls/recent/ | \
  jq -r '.urls[].url' > /opt/threat-intel/urlhaus_urls.txt`],
    [r`# abuse.ch ThreatFox (ransomware IOCs)
curl -s https://threatfox.abuse.ch/export/csv/recent/ | \
  grep -i "ransomware" | cut -d, -f3 > /opt/threat-intel/ransomware_iocs.txt`, r`# abuse.ch ThreatFox (IOCs from the last 7 days that mention ransomware)
curl -s -H "Auth-Key: $ABUSE_CH_KEY" https://threatfox-api.abuse.ch/api/v1/ \
  -d '{"query": "get_iocs", "days": 7}' | \
  jq -r '.data[] | select(tostring | test("ransom"; "i")) | .ioc' > /opt/threat-intel/ransomware_iocs.txt`],
  ],

  // Collecting evidence on Windows
  "collecting-volatile-evidence-from-compromised-host": [WMIC,
    [`wmic process list full > "$EVIDENCE_DIR/wmic_process_full.txt"\n`, `Get-CimInstance Win32_Process | Format-List * > "$EVIDENCE_DIR/process_full.txt"\n`],
    [r`wmic process get ProcessId,Name,CommandLine,ParentProcessId,ExecutablePath /FORMAT:CSV > \
  "$EVIDENCE_DIR/process_commandlines.csv"`, r`Get-CimInstance Win32_Process |
  Select-Object ProcessId,ParentProcessId,Name,CommandLine,ExecutablePath,CreationDate |
  Export-Csv "$EVIDENCE_DIR/process_commandlines.csv" -NoTypeInformation`],
  ],
  "detecting-fileless-malware-techniques": ["removed wmic commands, because Microsoft removed that tool from Windows 11. The PowerShell ones below them do the same",
    (text) => text.replace(/# List WMI event subscriptions \(filters, consumers, bindings\)\n(?:wmic [^\n]*\n)+\n# PowerShell enumeration of WMI subscriptions\n/, "# List WMI event subscriptions (filters, consumers, bindings), in Windows PowerShell 5.1\n"),
  ],

  // AWS WAF. The facts are from AWS's own pages: update-web-acl replaces every rule, a
  // request without the header doesn't match, version 2 of the CLI reads SearchString as
  // base64, regional metrics need the Region, and only REST APIs can have a Web ACL.
  "securing-api-gateway-with-aws-waf": ["corrected a rule that blocked every request, a command that deleted the rules from step 1, an alarm that could never go off and a search text that version 2 of the AWS CLI rejects. AWS WAF also can't be attached to HTTP APIs",
    ["- AWS API Gateway (REST or HTTP API) deployed with public endpoints\n", "- AWS API Gateway REST API deployed with public endpoints. AWS WAF can't be attached to an HTTP API, so for one of those, put CloudFront in front and attach the Web ACL there\n- AWS CLI version 2 and `jq`\n"],
    ["# Get the Web ACL ARN and lock token\n", ""],
    [r`# Update Web ACL to add rate limiting rule
aws wafv2 update-web-acl \
  --name api-gateway-waf \
  --scope REGIONAL \
  --id $(aws wafv2 list-web-acls --scope REGIONAL --query "WebACLs[?Name=='api-gateway-waf'].Id" --output text) \
  --lock-token $(aws wafv2 get-web-acl --name api-gateway-waf --scope REGIONAL --id WEB_ACL_ID --query 'LockToken' --output text) \
  --default-action '{"Allow":{}}' \
  --visibility-config '{
    "SampledRequestsEnabled": true,
    "CloudWatchMetricsEnabled": true,
    "MetricName": "api-gateway-waf"
  }' \
  --rules '[
`, r`# Adds the rules in a file to the Web ACL. update-web-acl replaces the whole list of
# rules, so this gets the current ones first and sends them along. If your Web ACL has
# more settings, such as custom response bodies, send those along too.
add_rules() {
  local id acl
  id=$(aws wafv2 list-web-acls --scope REGIONAL \
    --query "WebACLs[?Name=='api-gateway-waf'].Id" --output text)
  acl=$(aws wafv2 get-web-acl --name api-gateway-waf --scope REGIONAL --id "$id" --output json)
  aws wafv2 update-web-acl --name api-gateway-waf --scope REGIONAL --id "$id" \
    --lock-token "$(jq -r .LockToken <<< "$acl")" \
    --default-action "$(jq -c .WebACL.DefaultAction <<< "$acl")" \
    --visibility-config "$(jq -c .WebACL.VisibilityConfig <<< "$acl")" \
    --rules "$(jq -c --slurpfile new "$1" '.WebACL.Rules + $new[0]' <<< "$acl")"
}

# SearchString is /api/auth/login in base64, which version 2 of the AWS CLI expects
cat > rate-limits.json <<'EOF'
[
`],
    [`"SearchString": "/api/auth/login"`, `"SearchString": "L2FwaS9hdXRoL2xvZ2lu"`],
    [r`        "MetricName": "RateLimitLogin"
      }
    }
  ]'
`, r`        "MetricName": "RateLimitLogin"
      }
    }
]
EOF
add_rules rate-limits.json
`],
    ["```bash\n# Add Bot Control managed rule group\n# (Add to the rules array when updating the Web ACL)\n{\n", "Save this as `bot-control.json`, then run `add_rules bot-control.json`:\n\n```json\n[{\n"],
    [`    "MetricName": "BotControl"\n  }\n}\n`, `    "MetricName": "BotControl"\n  }\n}]\n`],
    ["```bash\n# Block requests without required API key header\n{\n", `This list has three:

- \`RequireAPIKey\` blocks requests whose \`x-api-key\` header is missing or empty. It doesn't check the key itself: API Gateway or your own code has to do that.
- \`GeoRestriction\` blocks requests from every country that isn't listed.
- \`MaxBodySize\` blocks requests with a body over 10 KB.

Save it as \`api-rules.json\`, then run \`add_rules api-rules.json\`:

\`\`\`json
[{
`],
    [`        "ByteMatchStatement": {
          "FieldToMatch": {
            "SingleHeader": {"Name": "x-api-key"}
          },
          "PositionalConstraint": "EXACTLY",
          "SearchString": "",
`, `        "SizeConstraintStatement": {
          "FieldToMatch": {"SingleHeader": {"Name": "x-api-key"}},
          "ComparisonOperator": "GT",
          "Size": 0,
`],
    ["}\n\n# Geo-restrict to allowed countries\n{\n", "},\n{\n"],
    ["}\n\n# Block oversized request bodies (prevent payload attacks)\n{\n", "},\n{\n"],
    [`    "MetricName": "MaxBodySize"\n  }\n}\n`, `    "MetricName": "MaxBodySize"\n  }\n}]\n`],
    all("Name=WebACL,Value=api-gateway-waf Name=Rule,Value=ALL \\\n", "Name=WebACL,Value=api-gateway-waf Name=Rule,Value=ALL Name=Region,Value=us-east-1 \\\n"),
  ],
  "implementing-cloud-waf-rules": ["corrected a search text that version 2 of the AWS CLI rejects",
    ["Deploy rate-based rules to protect login endpoints against brute force and credential stuffing attacks.\n", "Deploy rate-based rules to protect login endpoints against brute force and credential stuffing attacks. `SearchString` is the path `/api/auth/login` in base64, which version 2 of the AWS CLI expects.\n"],
    [`"SearchString": "/api/auth/login"`, `"SearchString": "L2FwaS9hdXRoL2xvZ2lu"`],
  ],

  // Standards and settings
  "implementing-aws-security-hub": [`${PCI}, and corrected the address of the CIS 5.0 standard`,
    all("PCI DSS v3.2.1", "PCI DSS v4.0.1"),
    ["standards/pci-dss/v/3.2.1", "standards/pci-dss/v/4.0.1"],
    ["arn:aws:securityhub:::ruleset/cis-aws-foundations-benchmark/v/5.0.0", "arn:aws:securityhub:us-east-1::standards/cis-aws-foundations-benchmark/v/5.0.0"],
    ["(see securing-container-registry)", "(see securing-container-registry-images)"],
  ],
  "implementing-aws-security-hub-compliance": [PCI,
    all("PCI DSS 3.2.1", "PCI DSS 4.0.1"),
    ["standards/pci-dss/v/3.2.1", "standards/pci-dss/v/4.0.1"],
  ],
  "implementing-cloud-vulnerability-posture-management": [PCI,
    ["| PCI DSS v3.2.1 |", "| PCI DSS v4.0.1 |"],
    ["--compliance pci_3.2.1_aws", "--compliance pci_4.0_aws"],
  ],
  "building-malware-incident-communication-template": ["replaced a NIST guide that was withdrawn in 2025 with its new edition",
    ["- NIST SP 800-61 Rev 2: Incident Communication Guidelines", "- NIST SP 800-61 Rev 3: Incident Response Recommendations and Considerations for Cybersecurity Risk Management (https://csrc.nist.gov/pubs/sp/800/61/r3/final)"],
  ],
  "building-detection-rule-with-splunk-spl": ["corrected the name of a MITRE ATT&CK technique",
    ["| T1048 | Exfiltration Over C2 |", "| T1048 | Exfiltration Over Alternative Protocol |"],
  ],
  "detecting-stuxnet-style-attacks": ["replaced three MITRE ATT&CK IDs that MITRE has withdrawn",
    ["- T0853\n- T0831\n- T0809\n- T0807\n", "- T0889\n- T0831\n- T0809\n- T0843\n"],
    all("T0833 - Modify Control Logic", "T0889 - Modify Program"),
  ],
  "performing-authenticated-scan-with-openvas": ["corrected the Docker install, whose file and image no longer exist",
    [r`# Pull Greenbone Community Edition containers
docker pull greenbone/gvm:stable

# Run with docker-compose
curl -fsSL https://greenbone.github.io/docs/latest/_static/docker-compose-22.4.yml \
  -o docker-compose.yml

# Start the stack
docker compose -f docker-compose.yml -p greenbone-community-edition up -d
`, r`# Download Greenbone's current compose file
curl -fsSL https://greenbone.github.io/docs/latest/_static/compose.yaml -o compose.yaml

# Start the stack (this also downloads the containers)
docker compose -f compose.yaml up -d
`],
    [r`docker compose -f docker-compose.yml -p greenbone-community-edition \
  logs -f gvmd 2>&1 | grep -i "feed"`, r`docker compose -f compose.yaml logs -f gvmd 2>&1 | grep -i "feed"`],
  ],

  // MITRE ATLAS moved these in October 2026. The ID a guide already had in its
  // header stays when MITRE still uses it.
  "detecting-model-extraction-attacks": [ATLAS,
    ["in the *Exfiltration* tactic, with three sub-techniques:", "in the *Exfiltration* tactic. Since October 2026 its three forms have IDs of their own:"],
    ["- **AML.T0024.000 — Infer Training Data Membership** (membership inference)", "- **AML.T0137.000 — Training Data Information from AI Models: Infer Membership** (membership inference, formerly AML.T0024.000)"],
    ["- **AML.T0024.001 — Invert AI Model** (model inversion)", "- **AML.T0137.002 — Training Data Information from AI Models: Invert AI Model** (model inversion, formerly AML.T0024.001)"],
    ["- **AML.T0024.002 — Extract ML Model** (model stealing)", "- **AML.T0135 — Outputs from AI Models** and **AML.T0005.001 — Replicate Behavior from Model Outputs** (model stealing, formerly AML.T0024.002)"],
    ["| AML.T0024.000 | Infer Training Data Membership | Exfiltration |", "| AML.T0137.000 | Training Data Information from AI Models: Infer Membership | Collection |"],
    ["| AML.T0024.001 | Invert AI Model | Exfiltration |", "| AML.T0137.002 | Training Data Information from AI Models: Invert AI Model | Collection |"],
    ["| AML.T0024.002 | Extract ML Model | Exfiltration |", "| AML.T0135 | Outputs from AI Models | Collection |"],
    ["the model leaks membership (AML.T0024.000).", "the model leaks membership (AML.T0137.000)."],
  ],
  "auditing-mcp-servers-for-tool-poisoning": [ATLAS,
    ["| AML.T0010 | ML Supply Chain Compromise |", "| AML.T0010 | Supply Chain Compromise |"],
    ["| AML.T0053 | LLM Plugin Compromise |", "| AML.T0053 | AI Agent Tool Invocation |"],
    ["| AML.T0057 | LLM Data Leakage |", "| AML.T0085.002 | Data from AI Services: Conversation Context and Memory |"],
  ],
  "defending-llms-with-guardrails": [ATLAS,
    ["| AML.T0057 | ATLAS: Exfiltration | LLM Data Leakage |", "| AML.T0085.002 | ATLAS: Collection | Data from AI Services: Conversation Context and Memory |"],
  ],
  "detecting-indirect-prompt-injection": [ATLAS,
    ["| AML.T0057 | LLM Data Leakage |", "| AML.T0085.002 | Data from AI Services: Conversation Context and Memory |"],
    ["| AML.T0053 | LLM Plugin Compromise |", "| AML.T0053 | AI Agent Tool Invocation |"],
  ],
  "securing-agentic-ai-tool-invocation": [ATLAS,
    ["| AML.T0053 | LLM Plugin Compromise |", "| AML.T0053 | AI Agent Tool Invocation |"],
    ["| AML.T0057 | LLM Data Leakage |", "| AML.T0085.002 | Data from AI Services: Conversation Context and Memory |"],
  ],
  "implementing-llm-guardrails-for-security": [ATLAS, ["- AML.T0056\n- AML.T0057\n", "- AML.T0085.003\n- AML.T0085.002\n"]],
  "detecting-ai-model-prompt-injection-attacks": [ATLAS, ["- AML.T0056\n", "- AML.T0085.003\n"]],
  "detecting-data-and-model-poisoning": [ATLAS,
    ["**AML.T0020 Poison Training Data**", "**AML.T0020 Training Data Poisoning**"],
    ["| AML.T0020 | Poison Training Data |", "| AML.T0020 | Training Data Poisoning |"],
    ["| AML.T0018 | Backdoor ML Model |", "| AML.T0018 | Manipulate AI Model Artifact |"],
    ["| AML.T0010 | ML Supply Chain Compromise |", "| AML.T0010 | Supply Chain Compromise |"],
    ["| AML.T0024 | Exfiltration via ML Inference API |", "| AML.T0024 | Exfiltration via AI Inference API |"],
  ],

  // Reference links
  "analyzing-campaign-attribution-evidence": [LINKS, ["https://www.cia.gov/static/9a5f1162fd0932c29e985f0159f56c07/Tradecraft-Primer-apr09.pdf", "https://www.cia.gov/resources/csi/static/Tradecraft-Primer-apr09.pdf"]],
  "analyzing-malware-family-relationships-with-malpedia": [LINKS, ["\n- [CyberAtlas: Malpedia Integration](https://www.cyberatlas.io/malpedia)", ""]],
  "analyzing-outlook-pst-for-email-forensics": [LINKS, ["- SANS Email Forensics: https://www.sans.org/blog/email-forensics/\n", ""]],
  "conducting-gdpr-compliance-assessment": [LINKS, ["https://edpb.europa.eu/our-work-tools/general-guidance_en", "https://www.edpb.europa.eu/documents_en"]],
  "detecting-container-escape-attempts": [LINKS, ["[Container Escape Techniques - HackTricks](https://book.hacktricks.xyz/linux-hardening/privilege-escalation/docker-security/docker-breakout-privilege-escalation)", "[Container Security - HackTricks](https://hacktricks.wiki/en/linux-hardening/containers-namespaces/container-security/index.html)"]],
  "detecting-entra-offensive-tools-in-graph-logs": [LINKS, ["https://learn.microsoft.com/entra/identity/monitoring-health/concept-aad-graph-activity-logs", "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadgraphactivitylogs"]],
  "implementing-api-security-testing-with-42crunch": [LINKS, ["- 42Crunch API Security Platform: https://42crunch.com/api-security-platform/", "- 42Crunch documentation: https://docs.42crunch.com/latest/"]],
  "implementing-api-threat-protection-with-apigee": [LINKS, ["- Wallarm Apigee Security Policies Guide: https://lab.wallarm.com/what/apigee-api-security-policies-howto/", "- Apigee policy reference: https://docs.cloud.google.com/apigee/docs/api-platform/reference/policies/reference-overview-policy"]],
  "implementing-email-sandboxing-with-proofpoint": [LINKS, ["https://community.proofpoint.com/", "https://proofpoint.my.site.com/community/s/"]],
  "implementing-network-access-control-with-cisco-ise": [LINKS,
    ["- [Cisco 802.1X Design Guide](https://www.cisco.com/c/en/us/support/docs/lan-switching/8021x/214843-guide-ieee-802-1x-deployment-with-cisco.html)\n", ""],
    ["\n- [Cisco ISE Wired 802.1X Configuration](https://www.networkcomputing.com/network-security/cisco-ise-wired-802-1x-configuration)", ""]],
  "performing-network-packet-capture-analysis": [LINKS, ["https://www.sans.org/cyber-security-courses/network-forensics/", "https://www.sans.org/cyber-security-courses/advanced-network-forensics-threat-hunting-incident-response/"]],
  "performing-sqlite-database-forensics": [LINKS, ["https://www.spyderforensics.com/sqlite-forensic-fundamentals-2025/", "https://www.spyderforensics.com/training/"]],
  "performing-yara-rule-development-for-detection": [LINKS, ["\n- [YARA Rule Crafting Deep Dive](https://cyberthreatintelligencenetwork.com/index.php/2024/09/11/yara-rule-crafting-a-deep-dive-into-signature-based-threat-hunting-strategies/)", ""]],

  // Mentions of guides that aren't in the library
  "auditing-cloud-with-cis-benchmarks": [SEE, ["(see conducting-cloud-penetration-testing)", "(see integrating-dast-with-owasp-zap-in-pipeline)"]],
  "building-cloud-siem-with-sentinel": [SEE, ["(see building-cloud-security-posture-management)", "(see implementing-cloud-security-posture-management)"]],
  "building-vulnerability-aging-and-sla-tracking": [SEE,
    ["- building-executive-vulnerability-risk-report", "- building-vulnerability-dashboard-with-defectdojo"],
    ["- implementing-security-metrics-and-kpis", "- building-vulnerability-exception-tracking-system"],
    ["- performing-remediation-validation-scanning", "- implementing-vulnerability-sla-breach-alerting"]],
  "detecting-attacks-on-scada-systems": [SEE, ["(see performing-ot-incident-response)", "(see implementing-ot-incident-response-playbook)"]],
  "detecting-cloud-threats-with-guardduty": [SEE, ["for Azure or GCP threat detection (see securing-azure-with-microsoft-defender or auditing-gcp-security-posture)", "for Azure or GCP threat detection (for Azure, see securing-azure-with-microsoft-defender)"]],
  "implementing-attack-path-analysis-with-xm-cyber": [SEE, ["- exploiting-active-directory-with-bloodhound", "- analyzing-active-directory-acl-abuse"]],
  "implementing-continuous-security-validation-with-bas": [SEE,
    ["- performing-purple-team-exercise", "- implementing-mitre-attack-coverage-mapping"],
    ["- implementing-siem-use-cases-for-detection", "- implementing-siem-use-case-tuning"],
    ["- implementing-threat-modeling-with-mitre-attack", "- mapping-mitre-attack-techniques"]],
  "implementing-iec-62443-security-zones": [SEE, ["(see implementing-network-microsegmentation)", "(see configuring-microsegmentation-for-zero-trust)"]],
  "implementing-ot-incident-response-playbook": [SEE, ["(see performing-ics-tabletop-exercise)", "(see performing-soc-tabletop-exercise)"]],
  "implementing-patch-management-for-ot-systems": [SEE, ["(see performing-ot-incident-response)", "(see implementing-ot-incident-response-playbook)"]],
  "implementing-patch-management-workflow": [SEE, ["- implementing-continuous-vulnerability-monitoring", "- building-vulnerability-scanning-workflow"]],
  "implementing-purdue-model-network-segmentation": [SEE, ["(see implementing-zone-conduit-model-for-ics)", "(see implementing-iec-62443-security-zones)"]],
  "implementing-rapid7-insightvm-for-scanning": [SEE,
    ["- building-vulnerability-data-pipeline-with-api", "- building-vulnerability-scanning-workflow"],
    ["- implementing-wazuh-for-vulnerability-detection", "- implementing-endpoint-detection-with-wazuh"],
    ["- performing-remediation-validation-scanning", "- performing-authenticated-vulnerability-scan"]],
  "implementing-vulnerability-remediation-sla": [SEE,
    ["- implementing-vulnerability-metrics-and-reporting", "- building-vulnerability-aging-and-sla-tracking"],
    ["- implementing-exception-management-process", "- building-vulnerability-exception-tracking-system"]],
  "implementing-zero-trust-in-cloud": [SEE, ["(see implementing-cloud-network-segmentation)", "(see implementing-gcp-vpc-firewall-rules)"]],
  "performing-agentless-vulnerability-scanning": [SEE,
    ["- implementing-wazuh-for-vulnerability-detection", "- implementing-endpoint-detection-with-wazuh"],
    ["- performing-remediation-validation-scanning", "- performing-authenticated-vulnerability-scan"]],
  "performing-asset-criticality-scoring-for-vulns": [SEE,
    ["- performing-business-impact-analysis", "- triaging-vulnerabilities-with-ssvc-framework"],
    ["- implementing-asset-management-program", "- performing-cloud-asset-inventory-with-cartography"]],
  "performing-authenticated-vulnerability-scan": [SEE,
    ["- performing-network-vulnerability-assessment", "- performing-agentless-vulnerability-scanning"],
    ["- implementing-continuous-vulnerability-monitoring", "- building-vulnerability-scanning-workflow"]],
  "performing-cve-prioritization-with-kev-catalog": [SEE,
    ["- building-vulnerability-data-pipeline-with-api", "- implementing-epss-score-for-vulnerability-prioritization"],
    ["- implementing-threat-intelligence-scoring", "- triaging-vulnerabilities-with-ssvc-framework"]],
  "performing-ot-network-security-assessment": [SEE, ["(see performing-web-app-penetration-test)", "(see integrating-dast-with-owasp-zap-in-pipeline)"]],
  "performing-ot-vulnerability-assessment-with-claroty": [SEE, [", or for penetration testing (see performing-ics-penetration-testing).", ", or for penetration testing."]],
  "performing-ot-vulnerability-scanning-safely": [SEE, ["for penetration testing of live OT systems (see performing-ics-penetration-testing).", "for penetration testing of live OT systems."]],
  "performing-plc-firmware-security-analysis": [SEE, [" See performing-ics-penetration-testing for authorized live testing procedures.", ""]],
  "prioritizing-vulnerabilities-with-cvss-scoring": [SEE,
    ["- prioritizing-patches-with-exploit-prediction-scoring", "- implementing-epss-score-for-vulnerability-prioritization"],
    ["- implementing-risk-based-vulnerability-management", "- performing-asset-criticality-scoring-for-vulns"]],
  "remediating-s3-bucket-misconfiguration": [SEE, ["(see implementing-cloud-dlp-policy)", "(see implementing-cloud-dlp-for-data-protection)"]],
  "scanning-infrastructure-with-nessus": [SEE,
    ["- implementing-continuous-vulnerability-monitoring", "- building-vulnerability-scanning-workflow"],
    ["- performing-network-vulnerability-assessment", "- performing-agentless-vulnerability-scanning"]],
};

// Kyverno 1.20 no longer runs the policy type these two guides used. The new
// policies follow enforcing-kubernetes-policies-with-kyverno.
const KYVERNO = "replaced Kyverno policies of a type that Kyverno 1.20 no longer runs";
const PODS = `  matchConstraints:
    resourceRules:
    - apiGroups: [""]
      apiVersions: ["v1"]
      operations: ["CREATE", "UPDATE"]
      resources: ["pods", "pods/ephemeralcontainers"]
  variables:
  - name: allContainers
    expression: >-
      object.spec.containers + object.spec.?initContainers.orValue([]) +
      object.spec.?ephemeralContainers.orValue([])
  validations:
`;

SECOND["securing-kubernetes-on-cloud"] = [`${KYVERNO}; ${SEE}`,
  ["(see implementing-cloud-devsecops)", "(see implementing-devsecops-security-scanning)"],
  [`# Kyverno policy: require images from approved registries
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: restrict-image-registries
spec:
  validationFailureAction: Enforce
  rules:
    - name: validate-registries
      match:
        any:
          - resources:
              kinds: ["Pod"]
      validate:
        message: "Images must come from approved registries"
        pattern:
          spec:
            containers:
              - image: "123456789012.dkr.ecr.us-east-1.amazonaws.com/* | gcr.io/my-gcp-project/*"
---
# Kyverno policy: require image digest (no mutable tags)
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: require-image-digest
spec:
  validationFailureAction: Enforce
  rules:
    - name: require-digest
      match:
        any:
          - resources:
              kinds: ["Pod"]
      validate:
        message: "Images must use digest references, not tags"
        pattern:
          spec:
            containers:
              - image: "*@sha256:*"
`, `# Kyverno policy: require images from approved registries.
# Start with Audit, fix what it reports, then change it to Deny.
apiVersion: policies.kyverno.io/v1
kind: ValidatingPolicy
metadata:
  name: restrict-image-registries
spec:
  validationActions: [Audit]
${PODS}  - message: Images must come from approved registries.
    expression: >-
      variables.allContainers.all(container,
        container.image.startsWith('123456789012.dkr.ecr.us-east-1.amazonaws.com/') ||
        container.image.startsWith('gcr.io/my-gcp-project/'))
---
# Kyverno policy: require image digest (no mutable tags)
apiVersion: policies.kyverno.io/v1
kind: ValidatingPolicy
metadata:
  name: require-image-digest
spec:
  validationActions: [Audit]
${PODS}  - message: Images must use digest references, not tags.
    expression: >-
      variables.allContainers.all(container, container.image.contains('@sha256:'))
`],
  ["4. Deploy Kyverno ClusterPolicy requiring images from approved private registries only", "4. Deploy a Kyverno policy requiring images from approved private registries only (see enforcing-kubernetes-policies-with-kyverno)"],
];

SECOND["implementing-image-provenance-verification-with-cosign"] = [KYVERNO,
  [`apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: verify-image-signature
spec:
  validationFailureAction: Enforce
  rules:
    - name: verify-cosign-signature
      match:
        any:
          - resources:
              kinds: ["Pod"]
      verifyImages:
        - imageReferences:
            - "ghcr.io/myorg/*"
          attestors:
            - entries:
                - keyless:
                    subject: "https://github.com/myorg/*"
                    issuer: "https://token.actions.githubusercontent.com"
                    rekor:
                      url: https://rekor.sigstore.dev
`, `# Put in your own organization, repository, workflow and branch.
# Before you block, set validationActions to [Deny] and failurePolicy to Fail.
apiVersion: policies.kyverno.io/v1
kind: ImageValidatingPolicy
metadata:
  name: verify-image-signature
spec:
  validationActions: [Audit]
  failurePolicy: Ignore
  webhookConfiguration:
    timeoutSeconds: 30
  matchConstraints:
    resourceRules:
    - apiGroups: [""]
      apiVersions: ["v1"]
      operations: ["CREATE", "UPDATE"]
      resources: ["pods"]
  matchImageReferences:
  - glob: ghcr.io/myorg/*
  validationConfigurations:
    mutateDigest: true
    verifyDigest: false
    required: true
  attestors:
  - name: github
    cosign:
      keyless:
        identities:
        - issuer: https://token.actions.githubusercontent.com
          subject: https://github.com/myorg/myapp/.github/workflows/release.yml@refs/heads/main
      ctlog:
        url: https://rekor.sigstore.dev
  variables:
  - name: allImages
    expression: >-
      images.?containers.orValue([]) + images.?initContainers.orValue([]) +
      images.?ephemeralContainers.orValue([])
  validations:
  - message: The image must be signed by our release workflow.
    expression: >-
      variables.allImages.map(image, verifyImageSignatures(image, [attestors.github])).all(count, count > 0)
`],
  ["## Transparency Log (Rekor)\n", "For exceptions, testing and moving to `Deny`, see enforcing-kubernetes-policies-with-kyverno.\n\n## Transparency Log (Rekor)\n"],
];

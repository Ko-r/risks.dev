// Corrections from a full read of the 20 guides in ../../src/featured-guides.json,
// on December 26, 2026. Used by ../fix-guides.mjs, which describes the format.
// Every change was checked against the maker's own documentation or code that day,
// and commands that could run offline were run against small local stand-ins.
export const FEATURED_DATE = "December 26, 2026";

const r = String.raw;
const all = (from, to) => [from, to, true];

export const FEATURED = {
  // 32 CFR Part 170 (sections 170.15, 170.16, 170.19, 170.21 and 170.22), and DoD class deviation 2026-O0025
  "achieving-cmmc-level-2-compliance": ["corrected how often Level 2 self-assessments are due, which requirements a POA&M may hold, which providers need FedRAMP, and the clause that replaced -7019 and -7020 in new contracts",
    ["**-7019/-7020** (NIST 800-171 self-assessment + SPRS), or the new **-7021** (CMMC requirement).", "**-7019/-7020** (NIST 800-171 self-assessment + SPRS, in older contracts), or **-7021** (CMMC requirement). Since February 2026, new DoD contracts carry **252.240-7997** instead of -7019/-7020."],
    ["/ cloud services touching CUI, and whether they meet **FedRAMP Moderate (or equivalency)**.", "/ cloud services touching CUI, and whether the cloud services meet **FedRAMP Moderate (or equivalency)**."],
    ["(the highest-weighted security requirements must be fully met — verify eligibility against 32 CFR Part 170)", "(only 1-point requirements, plus 3.13.11 when encryption is used but isn't FIPS-validated; never 3.1.20, 3.1.22, 3.10.3, 3.10.4, 3.10.5 or 3.12.4; see 32 CFR 170.21)"],
    ["- **Level 1** and a subset of Level 2 = annual **self-assessment** with an affirmation in SPRS.", "- **Level 1** = **self-assessment** every year. A subset of Level 2 = **self-assessment** every three years. Both need an affirmation in SPRS every year."],
    ["| ESP | External Service Provider — must meet FedRAMP Moderate / equivalency for CUI. |", "| ESP | External Service Provider. A cloud provider that handles CUI must meet FedRAMP Moderate / equivalency. Any other ESP that handles CUI is assessed as part of your own assessment. |"],
  ],
  // Tested on a real audit log from kube-apiserver 1.38.0 with kubectl 1.36.1
  "analyzing-kubernetes-audit-logs": ["corrected the example that looks for shells into pods, which could never match, and added watch requests to the one for secrets",
    [r`        verb = event.get("verb")
        resource = event.get("objectRef", {}).get("resource")
        user = event.get("user", {}).get("username")
        if verb == "create" and resource == "pods/exec":
            print(f"Pod exec by {user}")
`, r`        verb = event.get("verb")
        ref = event.get("objectRef", {})
        resource = ref.get("resource")
        subresource = ref.get("subresource")
        user = event.get("user", {}).get("username")
        # The log has resource "pods" and subresource "exec" or "attach". Current kubectl
        # versions connect with a WebSocket, logged as "get". Older ones are logged as "create".
        if resource == "pods" and subresource in ("exec", "attach") and verb in ("get", "create"):
            print(f"Pod {subresource} by {user}")
`],
    [`if verb in ("get", "list") and resource == "secrets":`, `if verb in ("get", "list", "watch") and resource == "secrets":`],
  ],
  // Prowler 5.55 (parser.py, ocsf.py and its CIS files), AWS, Microsoft and CIS pages. jq and the AWS CLI run on local test data
  "auditing-cloud-with-cis-benchmarks": ["corrected Prowler options that it rejects and result filters that found nothing; the root key check; an encryption loop that could replace stronger settings; a metric filter without an alarm; the Security Hub and Azure IDs; and control numbers that belong to older CIS versions",
    ["Choose the correct benchmark version for each cloud provider. Current versions as of 2025 include CIS AWS Foundations Benchmark v5.0, CIS Azure Foundations Benchmark v4.0, and CIS GCP Foundations Benchmark v4.0.", "Choose the correct benchmark version for each cloud provider. This guide uses the versions that were current in 2025: CIS AWS Foundations Benchmark v5.0, CIS Azure Foundations Benchmark v4.0, and CIS GCP Foundations Benchmark v4.0. CIS now offers newer ones (AWS 7.1, Azure 7.0 and GCP 5.0 in December 2026). Control numbers change between versions, so check which one your auditor wants and which one your tool has: Prowler 5.55 goes up to AWS 7.0, Azure 6.0 and GCP 5.0, and AWS Security Hub up to AWS 5.0."],
    ["| Database          | RDS encryption          | SQL TDE, auditing      |", "| Database          | RDS encryption          | (separate benchmark)   |"],
    all("--output-formats json-ocsf,html,csv", "--output-formats json-ocsf html csv"),
    [r`  --compliance cis_4.0_azure \
  --subscription-ids "sub-id-1,sub-id-2" \
`, r`  --compliance cis_4.0_azure \
  --az-cli-auth \
  --subscription-ids sub-id-1 sub-id-2 \
`],
    [`--project-ids "project-1,project-2"`, "--project-ids project-1 project-2"],
    [r`# Parse Prowler results for failed controls
cat ./cis-audit-*/prowler-output-*.json | \
  jq '[.[] | select(.StatusExtended == "FAIL")] | group_by(.CheckID) |
  map({control: .[0].CheckID, description: .[0].CheckTitle,
  failed_resources: length, severity: .[0].Severity}) |
  sort_by(-.failed_resources)'

# Generate compliance score by section
cat ./cis-audit-*/prowler-output-*.json | \
  jq 'group_by(.Section) | map({
    section: .[0].Section,
    total: length,
    passed: [.[] | select(.StatusExtended == "PASS")] | length,
    failed: [.[] | select(.StatusExtended == "FAIL")] | length,
    score: (([.[] | select(.StatusExtended == "PASS")] | length) / length * 100 | round)
  })'
`, r`# List the failed checks of the AWS scan
cat ./cis-audit-2*/prowler-output-*.ocsf.json | \
  jq -s 'add | map(select(.status_code == "FAIL")) | group_by(.metadata.event_code) |
  map({check: .[0].metadata.event_code, description: .[0].finding_info.title,
  failed_resources: length, severity: .[0].severity}) |
  sort_by(-.failed_resources)'

# Generate compliance score by section, which is the first number of each control.
# For the Azure and GCP scans, change the folder and use "CIS-4.0"
cat ./cis-audit-2*/prowler-output-*.ocsf.json | \
  jq -s 'add | map(select(.status_code == "PASS" or .status_code == "FAIL")) |
  map(. as $finding | .unmapped.compliance["CIS-5.0"][]? |
    {section: split(".")[0], status: $finding.status_code}) |
  group_by(.section) | map({
    section: .[0].section,
    total: length,
    passed: (map(select(.status == "PASS")) | length),
    failed: (map(select(.status == "FAIL")) | length),
    score: ((map(select(.status == "PASS")) | length) / length * 100 | round)
  })'
`],
    [r`# CIS 1.4: Ensure no root account access key exists
aws iam list-access-keys --user-name root
# If keys exist, delete them
aws iam delete-access-key --user-name root --access-key-id AKIAEXAMPLE

# CIS 2.1.1: Ensure S3 bucket default encryption is enabled
for bucket in $(aws s3api list-buckets --query 'Buckets[*].Name' --output text); do
  aws s3api put-bucket-encryption --bucket "$bucket" \
    --server-side-encryption-configuration '{
      "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
    }' 2>/dev/null && echo "Encrypted: $bucket" || echo "FAILED: $bucket"
done
`, r`# CIS 1.3: Ensure no root user access key exists. The result should be 0
aws iam get-account-summary --query 'SummaryMap.AccountAccessKeysPresent'
# If it isn't, sign in to the console as the root user and delete the key under
# Security credentials. Other users can't list or delete it

# CIS 2.1.1: Ensure S3 bucket policies deny HTTP requests. This lists the buckets without
# such a rule. (S3 has encrypted every new object by default since January 2023)
for bucket in $(aws s3api list-buckets --query 'Buckets[*].Name' --output text); do
  aws s3api get-bucket-policy --bucket "$bucket" --query Policy --output text 2>/dev/null | \
    grep -q 'aws:SecureTransport' || echo "No HTTPS-only rule: $bucket"
done
# To fix one, add a Deny statement with the condition "Bool": {"aws:SecureTransport": "false"}
# to its existing policy. put-bucket-policy replaces the whole policy, so keep the other statements
`],
    [r`# CIS 4.x: Configure CloudWatch metric filters and alarms
aws logs put-metric-filter \
`, r`# CIS 4.x: Configure CloudWatch metric filters and alarms. The trail must send its events to
# this log group: see --cloud-watch-logs-log-group-arn in "aws cloudtrail update-trail help"
aws logs put-metric-filter \
`],
    [r`  --filter-pattern '{ ($.errorCode = "*UnauthorizedAccess*") || ($.errorCode = "AccessDenied*") }' \
  --metric-transformations metricName=UnauthorizedAPICalls,metricNamespace=CISBenchmark,metricValue=1
`, r`  --filter-pattern '{ ($.errorCode = "*UnauthorizedOperation") || ($.errorCode = "AccessDenied*") }' \
  --metric-transformations metricName=UnauthorizedAPICalls,metricNamespace=CISBenchmark,metricValue=1

aws cloudwatch put-metric-alarm \
  --alarm-name UnauthorizedAPICalls \
  --namespace CISBenchmark --metric-name UnauthorizedAPICalls \
  --statistic Sum --period 300 --evaluation-periods 1 \
  --threshold 1 --comparison-operator GreaterThanOrEqualToThreshold \
  --alarm-actions arn:aws:sns:us-east-1:123456789012:security-alerts
`],
    ["# AWS: Enable CIS v5.0 in Security Hub\n", "# AWS: Enable CIS v5.0 in Security Hub (the ARN names the region you run this in)\n"],
    ["arn:aws:securityhub:::ruleset/cis-aws-foundations-benchmark/v/5.0.0", "arn:aws:securityhub:us-east-1::standards/cis-aws-foundations-benchmark/v/5.0.0"],
    [r`# Azure: Assign CIS benchmark policy initiative
`, r`# Azure: Assign the newest built-in CIS initiative (CIS Azure Foundations v3.0.0)
`],
    [r`  --policy-set-definition "1a5bb27d-173f-493e-9568-eb56638dbd0e" \
  --params '{"effect": {"value": "AuditIfNotExists"}}'
`, r`  --policy-set-definition "470a962c-86a0-433b-803a-3c176b5ce79c"
`],
    ["(e.g., 1.4 for root access key checks, 2.1.1 for S3 encryption)", "(e.g., in AWS v5.0, 1.3 for root access key checks, 2.1.1 for S3 bucket policies that deny HTTP)"],
    ["### Scenario: Pre-Audit CIS Assessment for SOC 2 Certification", "### Scenario: Pre-Audit CIS Assessment for a SOC 2 Report"],
    ["A SaaS company pursuing SOC 2 Type II certification needs", "A SaaS company preparing for a SOC 2 Type II report needs"],
    ["Assessment Date: 2025-02-23\nTool: Prowler v4.3.0\n\nOVERALL COMPLIANCE SCORE: 74%\n", "Assessment Date: 2026-12-07\nTool: Prowler v5.54.0\n\nOVERALL COMPLIANCE SCORE: 73%\n"],
    all(" controls passed)", " checks passed)"),
    ["  [1.4]   Root account has active access keys           - 3/45 accounts\n  [1.5]   MFA not enabled for root account              - 2/45 accounts\n  [2.1.1] S3 default encryption not enabled             - 12/45 accounts", "  [1.3]   Root account has active access keys           - 3/45 accounts\n  [1.4]   MFA not enabled for root account              - 2/45 accounts\n  [2.1.1] S3 bucket policy allows HTTP requests         - 12/45 accounts"],
    ["  [5.1]   VPC flow logs not enabled                     - 15/45 accounts\n  [5.4]   Security groups allow 0.0.0.0/0 ingress      - 22/45 accounts", "  [3.7]   VPC flow logs not enabled                     - 15/45 accounts\n  [5.3]   Security groups open admin ports to 0.0.0.0/0 - 22/45 accounts"],
    ["  High (Fix within 30 days):     S3 encryption, CloudTrail, VPC flow logs", "  High (Fix within 30 days):     S3 HTTP access, CloudTrail, VPC flow logs"],
  ],
  // Snyk Agent Scan 0.7.4 docs (risks.md, cli-reference.md), the MCP specification of July 28, 2026, and MITRE ATLAS 6.
  // Run against local servers over stdio, HTTP+SSE and Streamable HTTP
  "auditing-mcp-servers-for-tool-poisoning": ["corrected what the scanner detects and how to use it in CI, replaced an exposure check that missed current servers and hung on older ones, and removed mentions of the scanner's old proxy",
    ["(MITRE ATLAS **AML.T0010 ML Supply Chain Compromise**)", "(MITRE ATLAS **AML.T0010 Supply Chain Compromise**)"],
    ["This skill audits MCP servers end-to-end using Invariant Labs' **mcp-scan** for static and runtime analysis, plus manual checks for SSRF and authentication, and tool pinning to catch rug pulls.", "This skill audits MCP servers end-to-end using **Snyk Agent Scan** (formerly Invariant Labs' mcp-scan) for static analysis, plus manual checks for shadowing, toxic flows, SSRF and authentication, and tool pinning to catch rug pulls."],
    ["using Invariant Labs' mcp-scan for static/runtime scanning plus manual SSRF/auth checks and description pinning", "using Snyk Agent Scan (formerly Invariant Labs' mcp-scan) for static scanning plus manual SSRF/auth checks and description pinning"],
    ["- Statically scan all installed MCP servers for tool poisoning, shadowing, rug pulls, and toxic flows.\n- Inspect raw tool/prompt/resource descriptions for hidden or obfuscated instructions.", "- Statically scan all installed MCP servers for tool poisoning and risky capabilities.\n- Inspect raw tool/prompt/resource descriptions for hidden or obfuscated instructions, shadowing, and toxic flows."],
    ["## MITRE ATT&CK Mapping\n", "## MITRE ATLAS Mapping\n"],
    ["# Emit machine-readable JSON for CI\n", "# Save the results as JSON\n"],
    [r`mcp-scan flags tool poisoning, tool shadowing, cross-origin escalation, rug pulls, and toxic flows.
`, r`For MCP servers, version 0.7 reports four risks: hidden instructions in tool descriptions, untrusted content, private data, and destructive capabilities. It doesn't report shadowing, rug pulls or toxic flows by name, so look for those in steps 2 and 3. A toxic flow needs a mix of these: a tool that reads untrusted content, one that reads private data, and one that can send data out.

As a check in CI, add ${"`--ci`"}, which fails the job when risks remain. It needs ${"`--dangerously-run-mcp-servers`"} too, because nobody can answer the scanner's questions there. Only do this in a throwaway container, for configs whose servers you already reviewed:

${"```bash"}
uvx snyk-agent-scan@0.7.4 --ci --dangerously-run-mcp-servers ./mcp.json
${"```"}
`],
    ["zero-width/Unicode-smuggled text, or directives to call other tools.", "zero-width/Unicode-smuggled text, directives to call other tools, or text that changes how another server's tool should be used (shadowing)."],
    [r`# Confirm whether an SSE/HTTP MCP endpoint responds without credentials
curl -s -i http://mcp-host:8000/sse | head -n 20
`, r`# Current servers take POST requests at one address, often /mcp. A 401 means that it
# asks for sign-in. A 200 with the server's details means that it's open. Ask in both of
# these ways: MCP version 2026-07-28 replaced "initialize" with "server/discover", and a
# server that knows only one of them answers the other with an error, even when it's open
curl -s -i -w '\n' --max-time 10 http://mcp-host:8000/mcp \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"auth-check","version":"1.0"}}}'
curl -s -i -w '\n' --max-time 10 http://mcp-host:8000/mcp \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -H 'MCP-Protocol-Version: 2026-07-28' -H 'Mcp-Method: server/discover' \
  -d '{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"auth-check","version":"1.0"},"io.modelcontextprotocol/clientCapabilities":{}}}}'

# Older servers stream from /sse. An open one answers 200 and names its messages address.
# A 404 here only means that the server doesn't use this older method
curl -s -i -N --max-time 5 http://mcp-host:8000/sse
`],
    ["adding auth, pinning approved tools, and enabling the proxy.", "adding auth, and pinning approved tools."],
    ["https://invariantlabs.ai/blog/introducing-mcp-scan", "https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks"],
    ["| Hidden instructions in tool description | mcp-scan scan / inspect |", "| Hidden instructions in tool description | Scanner's scan / inspect |"],
    ["| Malicious server overrides trusted tool | mcp-scan cross-origin checks |", "| Malicious server overrides trusted tool | Read the descriptions of all servers together (step 2) |"],
    ["| Tool combo enabling exfiltration | mcp-scan toxic-flow analysis |", "| Tool combo enabling exfiltration | Combine the scanner's untrusted content and private data results |"],
    ["- [ ] All installed MCP configs statically scanned with mcp-scan", "- [ ] All installed MCP configs statically scanned with Snyk Agent Scan"],
    ["- [ ] Tool hashes pinned and rug-pull detection enabled", "- [ ] Approved tool descriptions saved and compared on a schedule"],
    ["- [ ] Runtime proxy guardrails evaluated or deployed where appropriate", "- [ ] Approval prompts kept on for tools that change or send data"],
  ],
  // Sigma specification 2, and sigma-cli 4.2.0 and 3.1.0 with their backends run on this rule; Splunk's CIM and Elastic's detection-rules
  "building-detection-rules-with-sigma": ["corrected an install that left the sigma command broken, the rule's tag and date, a Microsoft conversion that this rule can't use, two deployment examples that could never match, and GitHub actions built for Node 20, which GitHub has removed",
    ["      - uses: actions/checkout@v4\n      - uses: actions/setup-python@v5\n", "      - uses: actions/checkout@v7\n      - uses: actions/setup-python@v7\n"],
    ["using sigmac or pySigma backends.", "using pySigma backends, which replaced sigmac."],
    ["- Python 3.8+ with `pySigma` and appropriate backend (`pySigma-backend-splunk`, `pySigma-backend-elasticsearch`, `pySigma-backend-microsoft365defender`)", "- Python 3.11+ with `pySigma` and appropriate backend (`pySigma-backend-splunk`, `pySigma-backend-elasticsearch`, `pySigma-backend-kusto`)"],
    ["date: 2024/03/15\nmodified: 2024/03/15\n", "date: 2024-03-15\n"],
    all("attack.credential_access", "attack.credential-access"),
    [r`TargetImage="*\\lsass.exe" (GrantedAccess="*0x1010*" OR GrantedAccess="*0x1038*"
OR GrantedAccess="*0x1fffff*" OR GrantedAccess="*0x40*")
NOT (SourceImage="*\\svchost.exe") NOT (SourceImage="*\\csrss.exe")
NOT (SourceImage="*\\wininit.exe")
`, r`TargetImage="*\\lsass.exe" (GrantedAccess IN ("*0x1010*", "*0x1038*", "*0x1fffff*", "*0x40*"))
NOT (SourceImage IN ("*\\svchost.exe", "*\\csrss.exe", "*\\wininit.exe"))
`],
    [r`**Convert to Microsoft Sentinel KQL:**

${"```python"}
from sigma.backends.kusto import KustoBackend
`, r`**Convert to Microsoft Sentinel KQL:**

The rule above can't be converted this way, because the Defender XDR tables have no match for its ${"`process_access`"} log source. Use a rule whose log source they do have, such as ${"`process_creation`"}. The Kusto backend doesn't work with pySigma 2 yet, so give it its own virtual environment:

${"```bash"}
python3 -m venv kusto-env
kusto-env/bin/pip install "pySigma-backend-kusto>=1"
kusto-env/bin/python convert_kql.py
${"```"}

${"```python"}
# convert_kql.py
from sigma.rule import SigmaRule
from sigma.backends.kusto import KustoBackend
`],
    [r`backend = KustoBackend(processing_pipeline=microsoft_xdr_pipeline())
kql_query = backend.convert_rule(rule)
`, r`backend = KustoBackend(processing_pipeline=microsoft_xdr_pipeline())
rule = SigmaRule.from_yaml(open("process_creation_rule.yml").read())
kql_query = backend.convert_rule(rule)
`],
    [`"versions": {"attack": "14", "navigator": "4.9", "layer": "4.5"},`, `"versions": {"attack": "20", "navigator": "5.3.2", "layer": "4.5"},`],
    [r`**Splunk ES Correlation Search:**
${"```spl"}
| tstats summariesonly=true count from datamodel=Endpoint.Processes
  where Processes.process_name="*\\lsass.exe"
  by Processes.src, Processes.user, Processes.process_name, Processes.parent_process_name
| ${"`drop_dm_object_name(Processes)`"}
| where count > 0
`, r`**Splunk ES Correlation Search:**

The Endpoint data model records which processes start, not which ones open LSASS, so search the Sysmon events (event ID 10):

${"```spl"}
(source="WinEventLog:Microsoft-Windows-Sysmon/Operational" OR source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational")
  EventCode=10 TargetImage="*\\lsass.exe" GrantedAccess IN ("*0x1010*", "*0x1038*", "*0x1fffff*", "*0x40*")
  NOT SourceImage IN ("*\\svchost.exe", "*\\csrss.exe", "*\\wininit.exe")
| stats count min(_time) as firstTime max(_time) as lastTime by host, SourceImage, TargetImage, GrantedAccess
`],
    [r`**Elastic Security Rule (TOML format):**
${"```toml"}
[rule]
name = "LSASS Memory Access - Credential Dumping"
description = "Detects suspicious access to LSASS process memory"
risk_score = 73
severity = "high"
type = "eql"
query = '''
process where event.action == "access" and
  process.name == "lsass.exe" and
  not process.executable : ("*\\svchost.exe", "*\\csrss.exe")
'''

[rule.threat]
framework = "MITRE ATT&CK"
[[rule.threat.technique]]
id = "T1003"
name = "OS Credential Dumping"
`, r`**Elastic Security Rule (TOML format):**

In Sysmon's event 10, ${"`process`"} is the program that opens LSASS, and ${"`TargetImage`"} is LSASS:

${"```toml"}
[metadata]
creation_date = "2024/03/15"
maturity = "production"
updated_date = "2024/03/15"

[rule]
author = ["Your team"]
rule_id = "00000000-0000-4000-8000-000000000001"  # Make your own with uuidgen
name = "LSASS Memory Access - Credential Dumping"
description = "Detects suspicious access to LSASS process memory"
risk_score = 73
severity = "high"
type = "eql"
language = "eql"
index = ["winlogbeat-*", "logs-windows.sysmon_operational-*"]
query = '''
process where event.code == "10" and
  winlog.event_data.TargetImage : "*\\lsass.exe" and
  winlog.event_data.GrantedAccess : ("0x1010*", "0x1038*", "0x1fffff*", "0x40*") and
  not process.executable : ("*\\svchost.exe", "*\\csrss.exe", "*\\wininit.exe")
'''

[[rule.threat]]
framework = "MITRE ATT&CK"

[rule.threat.tactic]
id = "TA0006"
name = "Credential Access"
reference = "https://attack.mitre.org/tactics/TA0006/"

[[rule.threat.technique]]
id = "T1003"
name = "OS Credential Dumping"
reference = "https://attack.mitre.org/techniques/T1003/"
`],
  ],
  // Run with BIND 9.20. TheHive's own FAQ: https://strangebee.com/thehive/
  "building-incident-response-playbook": ["corrected the DNS block step, whose line stops BIND from loading its settings, and said that TheHive is no longer open source",
    [`2. Add to block zone: echo "zone evil.com { type master; file /etc/bind/db.sinkhole; };" >> /etc/bind/named.conf.local
3. Reload DNS: rndc reload`, `2. Add to block zone: echo 'zone "evil.com" { type master; file "/etc/bind/db.sinkhole"; };' >> /etc/bind/named.conf.local
3. Check the settings, then reload DNS: named-checkconf && rndc reload`],
    ["- **TheHive**: Open-source incident response platform with case templates that function as playbook frameworks", "- **TheHive**: Incident response platform with case templates that function as playbook frameworks (no longer open source: paid plans, and a free Community edition for non-commercial use)"],
  ],
  // AWS, Microsoft and Google Cloud documentation, and AWS's own price list. The role command was run against a local stand-in
  "conducting-cloud-incident-response": ["corrected a session block with a fixed past date, an Azure isolation that was never saved or attached to the VM, a CloudTrail search that filtered nothing, Google Cloud event names, log locations and keeping times, and the cost in the sample report",
    ["- Network traffic logging: VPC Flow Logs (AWS/GCP), NSG Flow Logs (Azure)", "- Network traffic logging: VPC Flow Logs (AWS/GCP), virtual network flow logs (Azure, which no longer lets you create the older NSG flow logs)"],
    [`Azure Activity Log events to investigate:
- Sign-in from anonymous IP or TOR exit node
- Service principal credential added
- Role assignment changes (Owner, Contributor added)
- VM created in unusual region
- Storage account access key regenerated
- Conditional Access policy modified or deleted
- MFA disabled for user account
`, `Azure Activity Log events to investigate:
- Role assignment changes (Owner, Contributor added)
- VM created in unusual region
- Storage account access key regenerated

Microsoft Entra sign-in and audit log events to investigate:
- Sign-in from anonymous IP or TOR exit node
- Service principal credential added
- Conditional Access policy modified or deleted
- MFA disabled for user account
`],
    [`- InsertInstance in unexpected zone
- SetBucketIamPolicy with allUsers
`, `- v1.compute.instances.insert in unexpected zone
- storage.setIamPermissions with allUsers
`],
    ["# Revoke all active sessions for compromised IAM role\n", "# Revoke all active sessions for compromised IAM role. The date must be the current time,\n# because only sessions from before it are blocked\n"],
    [`{"aws:TokenIssueTime":"2025-11-15T15:00:00Z"}}`, `{"aws:TokenIssueTime":"'"$(date -u +%Y-%m-%dT%H:%M:%SZ)"'"}}`],
    ["# Isolate VM with NSG deny-all rule\n", "# Isolate VM with NSG deny-all rules. They stop new connections, not ones that are already open\n"],
    ["$nsg | Add-AzNetworkSecurityRuleConfig -Name \"DenyAll\" -Priority 100 -Direction Inbound `\n  -Access Deny -Protocol * -SourceAddressPrefix * -SourcePortRange * `\n  -DestinationAddressPrefix * -DestinationPortRange *\n", "foreach ($direction in \"Inbound\", \"Outbound\") {\n  $nsg | Add-AzNetworkSecurityRuleConfig -Name \"DenyAll$direction\" -Priority 100 -Direction $direction `\n    -Access Deny -Protocol * -SourceAddressPrefix * -SourcePortRange * `\n    -DestinationAddressPrefix * -DestinationPortRange *\n}\n# Save the rules, then attach the NSG to the VM's network interface\n$nsg | Set-AzNetworkSecurityGroup\n$nic = Get-AzNetworkInterface -Name \"vm-nic\" -ResourceGroupName \"rg\"\n$nic.NetworkSecurityGroup = $nsg\n$nic | Set-AzNetworkInterface\n"],
    ["- Export Azure Activity Logs and Sign-in Logs (90-day retention by default)", "- Export Azure Activity Logs (kept for 90 days by default)"],
    ["- Export Azure AD audit logs\n- Capture NSG flow logs\n", "- Export Microsoft Entra sign-in and audit logs (kept for 30 days, or 7 with the free edition)\n- Capture virtual network flow logs\n"],
    [`# Search CloudTrail for API calls using instance role credentials from external IP
aws cloudtrail lookup-events --lookup-attributes \\
  AttributeKey=EventSource,AttributeValue=ec2.amazonaws.com \\
  --start-time 2025-11-14 --end-time 2025-11-16 \\
  | jq '.Events[] | select(.CloudTrailEvent | fromjson | .sourceIPAddress != "internal")'
`, `# Search CloudTrail for API calls that used the instance's role credentials from another address.
# The instance ID is the name of its role session. Look within the last 90 days, in each region,
# and replace the two addresses with the instance's own public and private one
aws cloudtrail lookup-events --lookup-attributes \\
  AttributeKey=Username,AttributeValue=i-0abc123 \\
  --start-time 2025-11-14 --end-time 2025-11-16 --output json \\
  | jq '.Events[].CloudTrailEvent | fromjson
    | select(.sourceIPAddress | IN("198.51.100.10", "10.0.1.25") | not)
    | {eventTime, eventName, sourceIPAddress, userAgent}'
`],
    ["AWS service logging all API calls across the AWS account; primary evidence source for AWS incident response", "AWS service logging API calls in the AWS account; primary evidence source for AWS incident response. Data events, such as reads of S3 objects, are only logged if you turn them on"],
    ["- **Cado Response**: Cloud-native forensics platform", "- **Darktrace / Forensic Acquisition & Investigation** (formerly Cado Response): Cloud-native forensics platform"],
    ["- **Prowler (AWS) / ScoutSuite (multi-cloud)**: Open-source", "- **Prowler / ScoutSuite** (both multi-cloud): Open-source"],
    ["GuardDuty - UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration", "GuardDuty - UnauthorizedAccess:IAMUser/MaliciousIPCaller"],
    ["Unauthorized EC2: $2,847 (4 hours x 12 x c5.4xlarge)", "Unauthorized EC2: $33 (4 hours x 12 x c5.4xlarge at $0.68 an hour)"],
    ["Total:            $2,974", "Total:            $160"],
  ],
  // Microsoft Graph permission pages, Microsoft's list of audit events, and MITRE ATT&CK 20.2
  "detecting-email-account-compromise": ["corrected the Microsoft Graph permissions, because the ones listed can't read inbox rules, risk detections or app grants; the audit event names; a kind of forwarding that the check missed; and two ransomware technique IDs. The guide doesn't cover Google Workspace, so its description no longer says so",
    ["Detect compromised O365 and Google Workspace email accounts by analyzing Unified Audit Logs", "Detect compromised O365 email accounts by analyzing Unified Audit Logs"],
    ["inbox rule creation/deletion (Set-InboxRule, New-InboxRule), external mail forwarding rules", "inbox rule creation and changes (New-InboxRule, Set-InboxRule), external mail forwarding rules"],
    ["- T1486\n- T1490\n- T1070\n", "- T1114.003\n- T1564.008\n- T1070\n"],
    ["inbox rule creation events (Set-InboxRule, New-InboxRule), and", "inbox rule events (New-InboxRule, Set-InboxRule, and UpdateInboxRules for rules made in the Outlook app), and"],
    ["- Microsoft Graph API application registration with Mail.Read, AuditLog.Read.All permissions", "- Microsoft Graph API application registration with these permissions: MailboxSettings.Read (inbox rules), AuditLog.Read.All (sign-ins), IdentityRiskEvent.Read.All (risk detections), Directory.Read.All (OAuth grants)"],
    ["3. Analyze rules for external forwarding (ForwardTo, RedirectTo external addresses)", "3. Analyze rules for external forwarding (forwardTo, forwardAsAttachmentTo, redirectTo external addresses)"],
  ],
  // CIS Docker Benchmark 1.8.0 as listed by Tenable, Docker's documentation and Docker Bench's README. The image and the
  // daemon settings were run with Docker 29
  "hardening-docker-containers-for-production": ["corrected daemon settings that stop Docker from starting, because they name files that nothing creates; moved the example to a base image that still gets updates; replaced an outdated Docker Bench image; and matched the control numbers to benchmark 1.8.0",
    ["FROM gcr.io/distroless/python3-debian12\n", "FROM gcr.io/distroless/python3-debian13\n"],
    ["# Set read-only filesystem expectation\nLABEL", "# Link the image to its source code\nLABEL"],
    ["### Step 2: Harden Docker Daemon Configuration\n\n```json\n", "### Step 2: Harden Docker Daemon Configuration\n\nThe five `tls` lines protect a daemon that listens on a network address. Docker won't start with them until those certificate files exist, so [make them first](https://docs.docker.com/engine/security/protect-access/), or leave the lines out if you only use the local socket. You don't need a setting for seccomp: Docker uses its own default profile unless you turn it off.\n\n```json\n"],
    [`  "seccomp-profile": "/etc/docker/seccomp-default.json",\n`, ""],
    ["```bash\ndocker run -d \\\n  --name production-app \\\n", "```bash\ndocker network create custom-bridge\n\ndocker run -d \\\n  --name production-app \\\n"],
    ["  --security-opt seccomp=/etc/docker/seccomp-default.json \\\n", ""],
    ["-w /usr/bin/docker -k docker\n", "-w /usr/bin/docker -k docker\n-w /usr/bin/dockerd -k docker\n"],
    ["# Run Docker Bench Security\ndocker run --rm --net host --pid host \\\n", "# Run Docker Bench Security. Build it yourself, because the image on Docker Hub is out of date\ngit clone https://github.com/docker/docker-bench-security.git\ndocker build --no-cache -t docker-bench-security docker-bench-security\ndocker run --rm --net host --pid host \\\n"],
    ["  -v /var/run/docker.sock:/var/run/docker.sock:ro \\\n  docker/docker-bench-security\n", "  -v /var/run/docker.sock:/var/run/docker.sock:ro \\\n  --label docker_bench_security \\\n  docker-bench-security\n"],
    ["# Verify no containers running as root\n", "# Verify no containers running as root (an empty value, 0 or root means root)\n"],
    ["| Read-only rootfs | --read-only flag | 5.12 |", "| Read-only rootfs | --read-only flag | 5.13 |"],
    ["| Drop capabilities | --cap-drop ALL | 5.3 |", "| Drop capabilities | --cap-drop ALL | 5.4 |"],
    ["| Resource limits | --memory, --cpus, --pids-limit | 5.10 |", "| Resource limits | --memory, --cpus, --pids-limit | 5.11, 5.12, 5.29 |"],
    ["| No new privileges | --security-opt no-new-privileges | 5.25 |", "| No new privileges | --security-opt no-new-privileges | 5.26 |"],
    ["| TLS for daemon | daemon.json TLS config | 2.6 |", "| TLS for daemon | daemon.json TLS config | 2.8 |"],
  ],
  // Run in Ubuntu 22.04 and 24.04 containers; Ubuntu's man pages, the GRUB manual, Microsoft's Azure page and ComplianceAsCode's CIS files
  "hardening-linux-endpoint-with-cis-benchmark": ["corrected SSH settings that the server ignored, a firewall that was turned on before SSH was allowed, commands and packages that Ubuntu doesn't have, password rules that were never written to a file and skipped existing accounts, audit rules that missed deleted files, and section numbers from an older benchmark",
    ["## Workflow\n\n### Step 1: Filesystem Configuration (Section 1)\n", "## Workflow\n\nThe commands are for Ubuntu, and the numbers are the sections in CIS's benchmarks for Ubuntu 22.04 and 24.04 (v2.0.0). Other versions and distributions can number them differently.\n\n### Step 1: Filesystem Configuration (Section 1)\n"],
    ["# 1.1.1 Disable unused filesystems\n", "# 1.1.1 Disable unused filesystems. squashfs and udf are Level 2 only. Azure needs udf to set up a VM\n"],
    [`# 1.1.2 Ensure /tmp is a separate partition with nodev,nosuid,noexec
# /etc/fstab entry:
# tmpfs /tmp tmpfs defaults,rw,nosuid,nodev,noexec,relatime 0 0
systemctl unmask tmp.mount
systemctl enable tmp.mount

# 1.1.8 Ensure nodev option on /dev/shm
`, `# 1.1.2 Ensure /tmp is a separate partition with nodev,nosuid,noexec (from the next restart)
echo "tmpfs /tmp tmpfs defaults,rw,nosuid,nodev,noexec,relatime 0 0" >> /etc/fstab
systemctl unmask tmp.mount

# 1.1.2.2 Ensure nodev option on /dev/shm
`],
    ["grub-mkpasswd-pbkdf2  # Generate hash, add to /etc/grub.d/40_custom\n", `grub-mkpasswd-pbkdf2  # Generate the hash
# Add these two lines to the end of /etc/grub.d/40_custom, then run update-grub:
#   set superusers="admin"
#   password_pbkdf2 admin <hash>
# Every start then waits for this password. For servers that must start on their own, first
# add --unrestricted to the CLASS line in /etc/grub.d/10_linux, so that only changes need it
`],
    ["### Step 2: Services and Network (Sections 2-3)", "### Step 2: Services and Network (Sections 2-4)"],
    ["# 2.2 Ensure NTP is configured", "# 2.3 Ensure NTP is configured"],
    ["# 3.1 Network parameters (host only, not router)", "# 3.3 Network parameters (host only, not router)"],
    [`# 3.4 Configure firewall (UFW or firewalld)
ufw enable
ufw default deny incoming
ufw default allow outgoing
ufw allow ssh
`, `# 4 Configure firewall (UFW or firewalld). Allow SSH before you turn it on
ufw allow ssh
ufw default deny incoming
ufw default allow outgoing
ufw enable
`],
    ["### Step 3: Access Control (Sections 4-5)", "### Step 3: Access Control (Section 5)"],
    [`# 5.2 SSH Server Configuration (/etc/ssh/sshd_config)
sed -i 's/#Protocol 2/Protocol 2/' /etc/ssh/sshd_config
cat >> /etc/ssh/sshd_config << 'EOF'
`, `# 5.1 SSH Server Configuration. sshd keeps the first value it finds for each setting, and
# sshd_config reads the files in sshd_config.d first, so lines added at its end can be ignored
cat > /etc/ssh/sshd_config.d/00-cis.conf << 'EOF'
`],
    [`systemctl restart sshd

# 5.3 Password policy (PAM)
# /etc/security/pwquality.conf
minlen = 14
dcredit = -1
ucredit = -1
ocredit = -1
lcredit = -1

# 5.4 User account settings
# /etc/login.defs
PASS_MAX_DAYS 365
PASS_MIN_DAYS 1
PASS_WARN_AGE 7

# Lock inactive accounts
useradd -D -f 30
`, `sshd -t && systemctl restart ssh  # On RHEL the service is called sshd
sshd -T | grep -i -E 'permitrootlogin|passwordauthentication|x11forwarding'  # Settings in use

# 5.3 Password policy (PAM)
apt install libpam-pwquality -y
mkdir -p /etc/security/pwquality.conf.d
cat > /etc/security/pwquality.conf.d/50-cis.conf << 'EOF'
minlen = 14
dcredit = -1
ucredit = -1
ocredit = -1
lcredit = -1
EOF

# 5.4 User account settings
sed -i -E -e 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS 365/' \\
  -e 's/^PASS_MIN_DAYS.*/PASS_MIN_DAYS 1/' \\
  -e 's/^PASS_WARN_AGE.*/PASS_WARN_AGE 7/' /etc/login.defs

# Lock inactive accounts
useradd -D -f 30

# Both of these only cover accounts made later, so change each existing account too.
# Look at the last change with chage -l first: a password older than 395 days locks the account
chage --maxdays 365 --mindays 1 --warndays 7 --inactive 30 username
`],
    ["### Step 4: Audit and Logging (Section 4)", "### Step 4: Audit and Logging (Section 6)"],
    ["# /etc/audit/rules.d/cis.rules\ncat >", `# Make sudo keep its own log, which one of the rules below watches
echo 'Defaults logfile="/var/log/sudo.log"' > /etc/sudoers.d/cis-logfile
chmod 440 /etc/sudoers.d/cis-logfile && visudo -cf /etc/sudoers.d/cis-logfile

# /etc/audit/rules.d/cis.rules
cat >`],
    ["-a always,exit -F arch=b64 -S unlink -S rmdir -S rename -k delete\n-w /sbin/insmod -p x -k modules\n-w /sbin/modprobe -p x -k modules\n", `-a always,exit -F arch=b64 -S unlink -S unlinkat -S rmdir -S rename -S renameat -S renameat2 -k delete
# insmod and modprobe are links to kmod
-w /usr/bin/kmod -p x -k modules
-a always,exit -F arch=b64 -S init_module -S finit_module -S delete_module -k modules
`],
    [`# Install OpenSCAP
apt install openscap-scanner scap-security-guide -y

# Run CIS benchmark assessment
`, `# Install OpenSCAP (Ubuntu 22.04 calls the package libopenscap8)
apt install openscap-scanner unzip -y

# Get the CIS rules from the ComplianceAsCode project. Ubuntu has no current package for them.
# On RHEL, install openscap-scanner and scap-security-guide with dnf instead
curl -LO https://github.com/ComplianceAsCode/content/releases/download/v0.1.83/scap-security-guide-0.1.83.zip
curl -LO https://github.com/ComplianceAsCode/content/releases/download/v0.1.83/scap-security-guide-0.1.83.zip.sha512
sha512sum -c scap-security-guide-0.1.83.zip.sha512 && unzip scap-security-guide-0.1.83.zip

# Run CIS benchmark assessment, with the file for your version, such as ssg-ubuntu2404-ds.xml
`],
    ["  /usr/share/xml/scap/ssg/content/ssg-ubuntu2204-ds.xml\n", "  scap-security-guide-0.1.83/ssg-ubuntu2204-ds.xml\n"],
  ],
  // CIS Microsoft Windows 11 Enterprise 5.1.1 as listed by CIS and Tenable, and the CIS-CAT Pro Assessor guide
  "hardening-windows-endpoint-with-cis-benchmark": ["matched the control numbers to the current benchmark (5.1.1), because several belonged to other settings; corrected the LAN Manager level; moved Autoplay from Level 2 to Level 1; and corrected the CIS-CAT commands, whose weekly task named a file and a profile that don't exist",
    ["- May impact usability (disabling autorun, restricting remote desktop, enhanced audit logging)", "- May impact usability (disabling Bluetooth services and the Print Spooler, restricting remote desktop)"],
    ["Import-GPO -BackupGpoName \"CIS Microsoft Windows 11 Enterprise v3.0.0 L1\" `", "# Use the backup name that is in your kit\nImport-GPO -BackupGpoName \"CIS Microsoft Windows 11 Enterprise v5.1.1 L1\" `"],
    ["### Step 3: Apply Key CIS Benchmark Categories\n", "### Step 3: Apply Key CIS Benchmark Categories\n\nThe numbers are from the CIS Microsoft Windows 11 Enterprise Benchmark v5.1.1. Other versions of Windows and of the benchmark can use different ones.\n"],
    ["  - Maximum password age: 365 days (1.1.3)", "  - Maximum password age: 365 days (1.1.2)"],
    ["  - Store passwords using reversible encryption: Disabled (1.1.6)", "  - Store passwords using reversible encryption: Disabled (1.1.7)"],
    ["  - Account lockout threshold: 5 invalid logon attempts (1.2.1)\n  - Account lockout duration: 15 minutes (1.2.2)\n  - Reset account lockout counter after: 15 minutes (1.2.3)\n", "  - Account lockout duration: 15 minutes (1.2.1)\n  - Account lockout threshold: 5 invalid logon attempts (1.2.2)\n  - Reset account lockout counter after: 15 minutes (1.2.4)\n"],
    ["**Local Policies - Audit Policy (Section 17)**:", "**Advanced Audit Policy Configuration (Section 17)**:"],
    ["  - Audit Security Group Management: Success (17.2.5)\n  - Audit Logon: Success and Failure (17.5.1)\n  - Audit Process Creation: Success (17.6.1)\n", "  - Audit Security Group Management: Success (17.2.2)\n  - Audit Process Creation: Success (17.3.2)\n  - Audit Logon: Success and Failure (17.5.4)\n"],
    ["  - Interactive logon: Do not display last user name: Enabled (2.3.7.1)", "  - Interactive logon: Don't display last signed-in: Enabled (2.3.7.2)"],
    ["  - Network security: LAN Manager authentication level: Send NTLMv2 response only (2.3.11.7)", "  - Network security: LAN Manager authentication level: Send NTLMv2 response only. Refuse LM & NTLM (2.3.11.6)"],
    ["# CIS-CAT produces an HTML/XML report with pass/fail per recommendation\n\n.\\Assessor-CLI.bat `\n  -b \"benchmarks\\CIS_Microsoft_Windows_11_Enterprise_Benchmark_v3.0.0-xccdf.xml\" `\n  -p \"Level 1 (L1) - Corporate/Enterprise Environment\" `\n  -rd \"C:\\CIS-Reports\" `\n  -nts\n", "# CIS-CAT produces an XML report, and an HTML one with -html, with pass/fail per recommendation\n\n# List the exact profile names in the benchmark\n.\\Assessor-CLI.bat -b \"benchmarks\\CIS_Microsoft_Windows_11_Enterprise_Benchmark_v5.1.1-xccdf.xml\" -bi\n\n.\\Assessor-CLI.bat `\n  -b \"benchmarks\\CIS_Microsoft_Windows_11_Enterprise_Benchmark_v5.1.1-xccdf.xml\" `\n  -p \"<Level 1 profile name from the list>\" `\n  -rd \"C:\\CIS-Reports\" `\n  -html\n"],
    ["# Create scheduled task for weekly CIS-CAT assessment\n$action = New-ScheduledTaskAction -Execute \"C:\\CIS-CAT\\Assessor-CLI.bat\" `\n  -Argument \"-b benchmarks\\CIS_Win11_v3.0.0-xccdf.xml -p Level1 -rd C:\\CIS-Reports -nts\"\n", "# Create scheduled task for weekly CIS-CAT assessment. Don't add -nts: without the date in its\n# name, each report would replace the last one\n$action = New-ScheduledTaskAction -Execute \"C:\\CIS-CAT\\Assessor-CLI.bat\" `\n  -WorkingDirectory \"C:\\CIS-CAT\" `\n  -Argument '-b \"benchmarks\\CIS_Microsoft_Windows_11_Enterprise_Benchmark_v5.1.1-xccdf.xml\" -p \"<Level 1 profile name from the list>\" -rd C:\\CIS-Reports -html'\n"],
    ["| **Scoring** | CIS recommendations are either Scored (compliance-measurable) or Not Scored (best-practice guidance) |", "| **Assessment Status** | CIS recommendations are either Automated (a tool can check them) or Manual (a person has to). Older benchmarks said Scored and Not Scored |"],
    ["Level 2 restrictions (disabling Autoplay, restricting Remote Desktop) break workflows", "Level 2 restrictions (disabling the Print Spooler, restricting Remote Desktop) break workflows"],
    ["CIS benchmarks assume domain-joined endpoints. Standalone systems require LGPO.exe or Microsoft Intune for baseline enforcement.", "The Enterprise benchmarks assume domain-joined endpoints. For standalone systems, use CIS's Stand-alone benchmarks, and LGPO.exe or Microsoft Intune for baseline enforcement."],
  ],
  // Splunk's add-on pages, Microsoft's Graph, advanced hunting and purge pages, and Squid's page on HTTPS
  "investigating-phishing-email-incident": ["corrected the Splunk message trace search, which used a source type and a field that don't exist; replaced a Graph request that read only one mailbox with one that finds every recipient; added the sign-in that Microsoft requires for a purge; and said when proxy logs can show a submitted password",
    ["Search for all recipients of the same phishing email in Splunk:\n", "Search for all recipients of the same phishing email in Splunk. This uses the fields of the Splunk Add-on for Microsoft Office 365:\n"],
    [`index=email sourcetype="o365:messageTrace"
(SenderAddress="attacker@evil-domain.com" OR Subject="Urgent: Password Reset Required"
 OR MessageId="<phishing-message-id@evil.com>")
earliest=-7d
| stats count by RecipientAddress, DeliveryStatus, MessageTraceId
`, `index=email sourcetype IN ("o365:graph:messagetrace", "o365:reporting:messagetrace")
(src_user="attacker@evil-domain.com" OR subject="Urgent: Password Reset Required"
 OR message_id="<phishing-message-id@evil.com>")
earliest=-7d
| stats count, values(status_code) AS status by recipient, message_id
`],
    ["Alternatively, use Microsoft Graph API:\n", "Alternatively, use Microsoft Graph API to search all mailboxes at once. This needs Defender for Office 365 and the `ThreatHunting.Read.All` permission. A request to `/users/<address>/messages` would read only that one mailbox:\n"],
    [`params = {
    "$filter": f"subject eq 'Urgent: Password Reset Required' and "
               f"receivedDateTime ge 2024-03-14T00:00:00Z",
    "$select": "sender,toRecipients,subject,receivedDateTime",
    "$top": 100
}
response = requests.get(
    "https://graph.microsoft.com/v1.0/users/admin@company.com/messages",
    headers=headers, params=params
)
messages = response.json()["value"]
`, `query = """
EmailEvents
| where Timestamp > ago(7d)
| where SenderFromAddress =~ "attacker@evil-domain.com"
    or Subject =~ "Urgent: Password Reset Required"
| project Timestamp, SenderFromAddress, RecipientEmailAddress, Subject, DeliveryAction
"""
response = requests.post(
    "https://graph.microsoft.com/v1.0/security/runHuntingQuery",
    headers=headers, json={"Query": query}
)
response.raise_for_status()
messages = response.json()["results"]
`],
    ["| stats count by src_ip, user, url, status\n```\n", "| stats count by src_ip, user, url, status\n```\n\nThis works only if the proxy decrypts HTTPS. Otherwise it logs a `CONNECT` request and never sees the `POST`, so treat everyone who visited the site as having entered a password.\n"],
    ["# Microsoft 365 Compliance Search and Purge\n", "# Microsoft 365 Compliance Search and Purge\n# A purge needs this kind of session, and the ExchangeOnlineManagement module 3.9.0 or later\nConnect-IPPSSession -EnableSearchOnlySession\n\n"],
    ["# After search completes, execute purge\n", "# After search completes, execute purge. It removes at most 10 items from each mailbox at a time\n"],
  ],
  // Run with mitreattack-python 6.5.0 and ATT&CK 20.2, and MITRE's pages on tactics, data sources and layers
  "mapping-mitre-attack-techniques": ["corrected the code that lists an adversary group's techniques, which stopped with an error, and brought the tactics, data sources, release schedule and Navigator versions up to date with ATT&CK 20",
    [`mitre.get_object_by_attack_id("G0016", "groups")`, `mitre.get_object_by_attack_id("G0016", "intrusion-set")`],
    ["mitre.get_techniques_used_by_group(apt29)\n", "mitre.get_techniques_used_by_group(apt29.id)\n"],
    [`"versions": {"attack": "14", "navigator": "4.9", "layer": "4.5"},\n`, `"versions": {"attack": "20", "navigator": "5.3.2", "layer": "4.5"},  # ATT&CK version from Step 1\n`],
    ["Adversary goal category in ATT&CK: Initial Access, Execution, Persistence, Privilege Escalation, Defense Evasion, Credential Access,", "Adversary goal category in ATT&CK: Reconnaissance, Resource Development, Initial Access, Execution, Persistence, Privilege Escalation, Stealth, Defense Impairment, Credential Access,"],
    ["| **Data Source** | ATT&CK v10+ component identifying telemetry required to detect a technique (e.g., Process Creation, Network Traffic) |", "| **Data Component** | Kind of telemetry that can show a technique (e.g., Process Creation). ATT&CK v18 retired the older Data Sources, and now links techniques to telemetry through detection strategies and analytics |"],
    ["ATT&CK releases major versions annually.", "ATT&CK releases a major version twice a year."],
  ],
  // CISA's KEV feed of December 23, 2026. The timeline table matches the one in BOD 26-04
  "performing-cve-prioritization-with-kev-catalog": ["replaced the example CVE, which isn't in the KEV catalog",
    ["- **CVE ID**: The CVE identifier (e.g., CVE-2024-3094)", "- **CVE ID**: The CVE identifier (e.g., CVE-2021-44228)"],
  ],
  // NIST CSWP 29 and SP 1302
  "performing-nist-csf-maturity-assessment": ["replaced a scoring step for Subcategories, which NIST advises against, used the CSF 2.0 names for the Tiers, and corrected two links that didn't lead to NIST's framework and tool",
    ["scoring organizational posture against the four Implementation Tiers (Partial, Risk-Informed, Repeatable, Adaptive) and producing", "scoring organizational posture against the four CSF Tiers, which CSF 1.1 called Implementation Tiers (Partial, Risk Informed, Repeatable, Adaptive), and producing"],
    ["using the four Implementation Tiers (Partial, Risk-Informed, Repeatable, Adaptive) to measure", "using the four CSF Tiers (Partial, Risk Informed, Repeatable, Adaptive) to measure"],
    ["### Implementation Tiers\n", "### CSF Tiers\n"],
    ["| Tier 2 | Risk-Informed |", "| Tier 2 | Risk Informed |"],
    ["1. Assess each CSF Category and Subcategory against Implementation Tiers\n2. For each subcategory, evaluate:\n", "1. Assess each CSF Category against the CSF Tiers. [NIST says](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.1302.pdf) that Tiers for the whole organization, a Function or a Category show more than Tiers for each Subcategory\n2. For each Category, evaluate:\n"],
    ["- NIST CSF 2.0: https://csf.tools/reference/nist-cybersecurity-framework/v2-0/\n", "- NIST CSF 2.0: https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf\n- CSF 2.0 with links between its parts, on a site that isn't NIST's: https://csf.tools/reference/nist-cybersecurity-framework/v2-0/\n"],
    ["- CSF 2.0 Reference Tool: https://csrc.nist.gov/projects/cybersecurity-framework", "- CSF 2.0 Reference Tool: https://csrc.nist.gov/Projects/cybersecurity-framework/Filters#/csf/filters"],
  ],
  // CISA AA23-075A and its #StopRansomware Guide, two US Treasury notices on LockBit, and Darktrace's product page
  "performing-ransomware-response": ["corrected the LockBit sanctions line, because the US has sanctioned LockBit's leader and affiliates; a backup rule for domain controllers that was the wrong way round; when CISA does say to power systems off; and the file names in the LockBit example",
    ["Extension:        .lockbit3\nRansom Note:      README-LOCKBIT.txt\n", "Extension:        .HLJkNskOq (differs between attacks)\nRansom Note:      HLJkNskOq.README.txt\n"],
    ["- **Do NOT**: Shut down encrypted systems; keep them powered on to preserve encryption keys in memory\n", "- **Do NOT**: Shut down encrypted systems that you can disconnect; keep them powered on to preserve encryption keys in memory. If you can't get a system off the network any other way, [CISA says](https://www.cisa.gov/stopransomware/ransomware-guide) to power it down to stop the spread, although this loses what is in memory\n"],
    ["- Check OFAC sanctions lists to verify the ransomware group is not a sanctioned entity (paying is legally risky)\n", "- Check OFAC sanctions lists for the ransomware group and for its known members and affiliates (paying is legally risky)\n"],
    ["OFAC Screening:         LockBit - not currently sanctioned entity (verify with counsel)\n", "OFAC Screening:         MATCH - OFAC sanctioned LockBit's leader and affiliates in 2024 (don't pay, ask counsel)\n"],
    ["(do NOT restore DC backups older than the dwell time)", "(do NOT restore DC backups made during the dwell time)"],
    ["- **Cado Response**: Cloud-native forensics platform", "- **Darktrace / Forensic Acquisition & Investigation** (formerly Cado Response): Cloud-native forensics platform"],
  ],
  // The code was run against moto and local stand-ins for the GitHub and PagerDuty APIs. AICPA's Trust Services Criteria
  "performing-soc2-type2-audit-preparation": ["corrected the evidence code, which read only the first page of users, pull requests and incidents; an access review that missed accounts nobody had ever used and flagged ones whose keys were in use; an old PagerDuty address; and the criteria for logs, vulnerability scans and incident response",
    // The original's header block splits this sentence over two lines
    (t) => t.replace(/Use when preparing for or maintaining SOC 2\s+Type II certification\./, "Use when preparing for or renewing a SOC 2 Type II report, which people often call a certification."),
    ["# Collect MFA status for all IAM users\nusers = iam.list_users()[\"Users\"]\n", "# Collect MFA status for all IAM users (a single list_users call returns 100 at most)\nusers = iam.get_paginator(\"list_users\").paginate().build_full_result()[\"Users\"]\n"],
    [`prs = requests.get(
    "https://api.github.com/repos/org/repo/pulls",
    params={"state": "closed", "base": "main", "per_page": 100},
    headers=headers,
).json()

change_evidence = []
for pr in prs:
    if not pr.get("merged_at"):
        continue
    reviews = requests.get(pr["url"] + "/reviews", headers=headers).json()
`, `
def get_all(url, params=None):
    """GitHub returns 100 items per page at most, so read every page."""
    items = []
    while url:
        response = requests.get(url, params=params, headers=headers, timeout=30)
        response.raise_for_status()
        items += response.json()
        url, params = response.links.get("next", {}).get("url"), None
    return items

prs = get_all(
    "https://api.github.com/repos/org/repo/pulls",
    {"state": "closed", "base": "main", "per_page": 100},
)

change_evidence = []
for pr in prs:
    # Keep what was merged in the audit period
    if not "2025-04-01" <= (pr.get("merged_at") or "") < "2026-04-01":
        continue
    reviews = get_all(pr["url"] + "/reviews", {"per_page": 100})
`],
    [`    {"control": "CC7.1", "check": "CloudTrail logging enabled"},
    {"control": "CC7.2", "check": "GuardDuty findings under threshold"},
`, `    {"control": "CC7.1", "check": "Vulnerability scans ran on schedule"},
    {"control": "CC7.2", "check": "CloudTrail logging enabled, GuardDuty findings under threshold"},
`],
    [`            "CC7.1": ["cloudtrail_config.json", "siem_dashboard.png"],
            "CC7.2": ["guardduty_findings_summary.csv"],
            "CC7.3": ["vulnerability_scan_reports/"],
`, `            "CC7.1": ["vulnerability_scan_reports/"],
            "CC7.2": ["cloudtrail_config.json", "siem_dashboard.png", "guardduty_findings_summary.csv"],
            "CC7.3": ["incident_evaluations.csv"],
            "CC7.4": ["incident_response_records.csv"],
`],
    [r`import boto3
from datetime import datetime, timedelta

iam = boto3.client("iam")

# Find users with no activity in 90 days
inactive_threshold = datetime.utcnow() - timedelta(days=90)
report = iam.get_credential_report()["Content"].decode()

inactive_users = []
for line in report.strip().split("\n")[1:]:
    fields = line.split(",")
    username = fields[0]
    last_used = fields[4]
    if last_used not in ("N/A", "no_information"):
        last_date = datetime.strptime(last_used, "%Y-%m-%dT%H:%M:%S+00:00")
        if last_date < inactive_threshold:
            inactive_users.append({"user": username, "last_active": last_used})
`, `import boto3
import csv
import io
import time
from datetime import datetime, timedelta, timezone

iam = boto3.client("iam")

# AWS has no report to give until you ask for one
while iam.generate_credential_report()["State"] != "COMPLETE":
    time.sleep(2)
report = iam.get_credential_report()["Content"].decode()

# Find users whose password and access keys weren't used in 90 days
inactive_threshold = datetime.now(timezone.utc) - timedelta(days=90)
used_columns = ["password_last_used", "access_key_1_last_used_date", "access_key_2_last_used_date"]

inactive_users = []
for row in csv.DictReader(io.StringIO(report)):
    # Someone who never signed in counts from the day the account was made
    dates = [row["user_creation_time"]] + [row[column] for column in used_columns]
    last_active = max(datetime.fromisoformat(date) for date in dates if date[:1].isdigit())
    if last_active < inactive_threshold:
        inactive_users.append({"user": row["user"], "last_active": last_active.isoformat()})
`],
    ["### Vulnerability Management Evidence for CC7.2\n", "### Vulnerability Management Evidence for CC7.1\n"],
    ["### Incident Response Evidence for CC7.3\n", "### Incident Response Evidence for CC7.3 and CC7.4\n"],
    [`incidents = requests.get(
    "https://pagerduty.com/api/v1/incidents",
    params={"since": "2025-04-01", "until": "2026-03-31"},
    headers={"Authorization": f"Token token={pd_token}"},
).json()

ir_evidence = {
    "total_incidents": len(incidents["incidents"]),
`, `# PagerDuty gives 6 months per request and 100 incidents per page at most
quarters = ["2025-04-01", "2025-07-01", "2025-10-01", "2026-01-01", "2026-04-01"]
incidents = []
for since, until in zip(quarters, quarters[1:]):
    more = True
    offset = 0
    while more:
        page = requests.get(
            "https://api.pagerduty.com/incidents",
            params={"since": since, "until": until, "limit": 100, "offset": offset},
            headers={"Authorization": f"Token token={pd_token}"},
            timeout=30,
        ).json()
        incidents += page["incidents"]
        more = page["more"]
        offset += 100

ir_evidence = {
    "total_incidents": len(incidents),
`],
    ["        for inc in incidents[\"incidents\"]\n", "        for inc in incidents\n"],
  ],
  // The commands were run with the AWS CLI against moto. AWS's IAM, CloudTrail and EventBridge pages
  "securing-aws-iam-permissions": ["corrected a policy that would have blocked every role and workload, and that was never attached; an address condition that can never match; a loop that read all user names as one; and an alert for the root user that missed console sign-ins and sent nothing",
    ["- AWS account with administrative access or IAM:FullAccess permissions\n", "- AWS account with administrative access. The `IAMFullAccess` policy covers the `aws iam` commands, but not Access Analyzer, Organizations, Config or EventBridge\n"],
    ["aws iam list-users --query 'Users[*].UserName' --output text | while read user; do\n", "aws iam list-users --query 'Users[*].[UserName]' --output text | while read user; do\n"],
    ["Add IAM policy conditions for MFA enforcement, source IP restrictions, and time-based access windows.\n", "Add IAM policy conditions for MFA enforcement, source IP restrictions, and time-based access windows. `aws:SourceIp` only works with public addresses, so use your own public range here. For requests that come through a VPC endpoint, use `aws:VpcSourceIp` instead.\n"],
    [`        "IpAddress": {"aws:SourceIp": "10.0.0.0/8"},
        "DateGreaterThan": {"aws:CurrentTime": "2025-01-01T00:00:00Z"}
`, `        "IpAddress": {"aws:SourceIp": "203.0.113.0/24"},
        "DateGreaterThan": {"aws:CurrentTime": "2027-01-04T08:00:00Z"},
        "DateLessThan": {"aws:CurrentTime": "2027-01-08T18:00:00Z"}
`],
    [`# Enforce MFA via SCP at the organization level
aws organizations create-policy \\
  --name RequireMFA \\
`, `# Enforce MFA via SCP at the organization level. Run this in the management account.
# ArnLike limits it to IAM users, because roles that programs use have no MFA. ViaAWSService
# lets services such as CloudFormation keep working for a user who signed in with MFA.
# IAM users that programs use are blocked too, so move those to roles first
aws organizations create-policy \\
  --name RequireMFA \\
  --description "Deny IAM users who signed in without MFA" \\
`],
    [`        "Condition": {
          "BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}
        }
      }
    ]
  }'
`, `        "Condition": {
          "ArnLike": {"aws:PrincipalArn": "arn:aws:iam::*:user/*"},
          "Bool": {"aws:ViaAWSService": "false"},
          "BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}
        }
      }
    ]
  }'

# The policy does nothing until you attach it. Try it on one test account first
aws organizations attach-policy --policy-id p-examplepolicyid111 --target-id 123456789012
`],
    [`# EventBridge rule to detect root account usage
aws events put-rule \\
  --name DetectRootUsage \\
  --event-pattern '{
    "detail-type": ["AWS API Call via CloudTrail"],
    "detail": {
      "userIdentity": {"type": ["Root"]}
    }
  }'
`, `# EventBridge rule to detect root account usage. A rule only sees its own Region, which needs a
# CloudTrail trail. Root sign-ins appear in us-east-1, us-east-2 or us-west-2, so repeat both
# commands in those three and in every other Region you use
aws events put-rule \\
  --region us-east-1 \\
  --name DetectRootUsage \\
  --event-pattern '{
    "detail-type": ["AWS API Call via CloudTrail", "AWS Console Sign In via CloudTrail"],
    "detail": {
      "userIdentity": {"type": ["Root"]}
    }
  }'

# Send the alert to an SNS topic in the same Region as the rule. The topic's access policy
# must let events.amazonaws.com publish
aws events put-targets \\
  --region us-east-1 \\
  --rule DetectRootUsage \\
  --targets "Id=1,Arn=arn:aws:sns:us-east-1:123456789012:security-alerts"
`],
  ],
  // GitHub's documentation, its Node 20 notice, and the tags of both actions on GitHub
  "securing-github-actions-workflows": ["corrected the CODEOWNERS lines, which named user accounts instead of teams and didn't protect the file itself; said which settings make approvals happen; and moved the pinned actions off versions built for Node 20, which GitHub has removed",
    ["- uses: actions/checkout@v4\n", "- uses: actions/checkout@v7\n"],
    ["- uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11  # v4.1.1\n", "- uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1  # v7.0.1\n"],
    all("- uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11\n", "- uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1  # v7.0.1\n"),
    ["\n\n# Use Dependabot to auto-update pinned SHAs\n# .github/dependabot.yml\nversion: 2\n", "\n```\n\nUse Dependabot to auto-update the pinned SHAs. This goes in a file of its own, `.github/dependabot.yml`:\n\n```yaml\nversion: 2\n"],
    ["- uses: actions/github-script@60a0d83039c74a4aee543508d2ffcb1c3799cdea\n", "- uses: actions/github-script@3a2844b7e9c422d3c10d287c895573f7108da1b3  # v9.0.0\n"],
    ["# This checks out the BASE branch, not the PR\n", "# This checks out the default branch, not the PR\n"],
    ["    environment: production  # Requires approval\n", "    environment: production  # Waits for approval once you add required reviewers (Settings > Environments)\n"],
    [`.github/workflows/ @security-team @platform-team
.github/actions/ @security-team @platform-team
`, `# Write a team as @organization/team, and give it write access to the repository
.github/workflows/ @your-org/security-team @your-org/platform-team
.github/actions/ @your-org/security-team @your-org/platform-team
.github/CODEOWNERS @your-org/security-team

# Turn on "Require review from Code Owners" in the branch protection rule or ruleset for main.
# Without it, GitHub asks these teams for a review but doesn't wait for one
`],
    [`# 1. Settings > Actions > General > Fork PR policies
#    - Require approval for first-time contributors
#    - Require approval for all outside collaborators
`, `# 1. Settings > Actions > General > Approval for running fork pull request workflows from contributors
#    - Choose "Require approval for all external contributors". With the other two choices, one
#      small merged change is enough to never need approval again
`],
    ["| Environment Protection | GitHub feature requiring manual approval before jobs accessing an environment can run |", "| Environment Protection | GitHub feature requiring manual approval before jobs accessing an environment can run, once you add required reviewers. Private repositories need GitHub Enterprise for this |"],
  ],
  // NIST SP 800-61r3 (RS.MA-03), Mandiant's M-Trends 2026, and TheHive's own FAQ: https://strangebee.com/thehive/
  "triaging-security-incident": ["corrected the incident categories, which NIST SP 800-61r3 doesn't define; updated the dwell time to the median that Mandiant reports; and said that TheHive is no longer open source",
    ["- Incident classification taxonomy aligned to NIST SP 800-61r3 categories\n", "- Incident classification taxonomy that your team has agreed on (NIST SP 800-61r3 says to group incidents by type, but doesn't set the types)\n"],
    ["Map the alert to a standard incident category per NIST SP 800-61r3:\n", "Map the alert to one of your team's incident types. This is a common set:\n"],
    ["average is 10 days per Mandiant M-Trends 2025 |", "the worldwide median was 14 days in 2025, per Mandiant M-Trends 2026 |"],
    ["- **TheHive**: Open-source incident response platform for case management, task tracking, and team collaboration", "- **TheHive**: Incident response platform for case management, task tracking, and team collaboration (no longer open source: paid plans, and a free Community edition for non-commercial use)"],
    ["Type:            [NIST category]\n", "Type:            [incident type from Step 2]\n"],
  ],
};

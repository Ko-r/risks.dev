// Corrections from running the defensive guides' samples locally on December 20, 2026,
// and checking plugin, field and command names against each tool's own source.
// Used by ../fix-guides.mjs, which describes the format.
export const LOCAL_DATE = "December 20, 2026";

const r = String.raw;
const VOL = "replaced Volatility plugins that don't exist in Volatility 3";
const FIELDS = "corrected Wireshark field names";
const LABELS = "marked shell commands as shell instead of Python";
const KRBTGT = "replaced a KRBTGT reset command that isn't part of Windows";
const IDT = `# Volatility 3 has no Windows IDT plugin. If Volatility 2 supports the image, use its idt plugin:
# vol.py -f memory.dmp --profile=PROFILE idt`;
const CLIPBOARD = `# Volatility 3 has no clipboard plugin. If Volatility 2 supports the image, use its clipboard plugin:
# vol.py -f IMAGE --profile=PROFILE clipboard`;
const RESET = `# Run this on a writable domain controller. Windows replaces the password typed here with its own random one
Set-ADAccountPassword -Identity krbtgt -Reset -NewPassword (ConvertTo-SecureString "Aa1!$([guid]::NewGuid())" -AsPlainText -Force)`;
const COLUMNS = "corrected Sentinel column names";
const SIGMA = "rewrote a Sigma rule in the current correlation format, because current Sigma tools reject the old one";
const EVENT_DATA = ["TargetUserName", "ServiceName", "TicketEncryptionType", "IpAddress"]
  .map((f) => `| parse EventData with * '${f}">' ${f} "<" *`).join("\n");
const asShell =(comment) => ["```python\n" + comment, "```bash\n" + comment];

// Suricata needs a backslash at the end of each line of a rule that is split over several lines.
const JOIN = "added the line-ending backslashes that Suricata needs in rules split over several lines";
const joinRules = (text) => text.replace(/^[ \t]*(?:alert|drop|reject|pass) .*\(\n(?:.*\n)*?.*\)$/gm,
  (rule) => rule.split("\n").map((line, i, all) => (i === all.length - 1 || line.endsWith("\\") ? line : `${line} \\`)).join("\n"));
const MODBUS_OFF = "# Suricata's Modbus detection is off by default. In suricata.yaml, set app-layer.protocols.modbus.enabled to yes\n";

export const LOCAL = {
  "configuring-aws-verified-access-for-ztna": ["corrected access policies that used functions and device fields that don't exist, one of which let any Mac in as an administrator",
    ["context.crowdstrike.assessment.sensor_config.status == \"active\"\n};\n\n// Deny access from unmanaged", "context.crowdstrike.assessment.sensor_config > 70\n};\n\n// Deny access from unmanaged"],
    ["    !context.crowdstrike.assessment.sensor_config.status == \"active\"\n", "    !(context has crowdstrike)\n"],
    ["// Time-based access - only during business hours (UTC)\n", "// Contractors can only read, and need a higher device score\n"],
    ["    context.idc.groups.contains(\"admins\") &&\n", "    context.idc.groups has \"ADMINS_GROUP_ID\" &&   // IAM Identity Center uses group IDs, not names\n"],
    ["    context.crowdstrike.assessment.os_version.startswith(\"Windows 11\") ||\n    context.crowdstrike.assessment.os_version.startswith(\"macOS 14\")\n", "    (context.crowdstrike.platform == \"Windows 11\" ||\n     context.crowdstrike.platform == \"macOS\")\n"],
    ["context.okta.email.endsWith(\"@company.com\")", "context.okta.email like \"*@company.com\""],
  ],
  "auditing-terraform-infrastructure-for-security": ["rewrote policy checks that never matched a Terraform plan, so they always passed",
    [`package terraform.aws.s3

deny[msg] {
    resource := input.resource.aws_s3_bucket[name]
    not resource.server_side_encryption_configuration
    msg := sprintf("S3 bucket '%s' must have server-side encryption enabled", [name])
}`, `package terraform.aws.s3

import rego.v1

# Counts planned resources, because encryption is set in a separate resource
planned(kind) := count([r | some r in input.resource_changes; r.type == kind; r.change.actions != ["delete"]])

deny contains msg if {
    buckets := planned("aws_s3_bucket")
    encrypted := planned("aws_s3_bucket_server_side_encryption_configuration")
    encrypted < buckets
    msg := sprintf("%d S3 buckets planned, but only %d have encryption settings", [buckets, encrypted])
}`],
    [`package terraform.aws.iam

deny[msg] {
    resource := input.resource.aws_iam_policy[name]
    statement := resource.policy.Statement[_]
    statement.Action == "*"
    statement.Effect == "Allow"
    msg := sprintf("IAM policy '%s' must not use wildcard (*) actions", [name])
}

deny[msg] {
    resource := input.resource.aws_iam_policy[name]
    statement := resource.policy.Statement[_]
    statement.Resource == "*"
    statement.Effect == "Allow"
    contains(statement.Action[_], "*")
    msg := sprintf("IAM policy '%s' has overly permissive actions on wildcard resources", [name])
}`, `package terraform.aws.iam

import rego.v1

# Actions, resources and statements can each be one item or a list
as_list(x) := x if is_array(x)

as_list(x) := [x] if not is_array(x)

allowed contains [resource.address, statement] if {
    some resource in input.resource_changes
    resource.type == "aws_iam_policy"
    some statement in as_list(json.unmarshal(resource.change.after.policy).Statement)
    statement.Effect == "Allow"
}

deny contains msg if {
    some [name, statement] in allowed
    "*" in as_list(statement.Action)
    msg := sprintf("IAM policy '%s' must not use wildcard (*) actions", [name])
}

deny contains msg if {
    some [name, statement] in allowed
    "*" in as_list(statement.Resource)
    some action in as_list(statement.Action)
    contains(action, "*")
    msg := sprintf("IAM policy '%s' has overly permissive actions on wildcard resources", [name])
}`],
    [`package terraform.aws.security_group

deny[msg] {
    resource := input.resource.aws_security_group_rule[name]
    resource.type == "ingress"
    resource.cidr_blocks[_] == "0.0.0.0/0"
    resource.from_port <= 22
    resource.to_port >= 22
    msg := sprintf("Security group rule '%s' allows SSH from 0.0.0.0/0", [name])
}`, `package terraform.aws.security_group

import rego.v1

deny contains msg if {
    some resource in input.resource_changes
    resource.type == "aws_security_group_rule"
    rule := resource.change.after
    rule.type == "ingress"
    "0.0.0.0/0" in rule.cidr_blocks
    rule.from_port <= 22
    rule.to_port >= 22
    msg := sprintf("Security group rule '%s' allows SSH from 0.0.0.0/0", [resource.address])
}`],
    ["# Run Conftest for easier OPA policy testing\nconftest test tfplan.json --policy ./policy/ --output json", "# Run Conftest for easier OPA policy testing (without --all-namespaces it skips these policies and passes)\nterraform show -json tfplan > tfplan.json\nconftest test tfplan.json --policy ./policy/ --all-namespaces --output json"],
    ["          conftest test terraform/tfplan.json \\\n", "          conftest test terraform/tfplan.json --all-namespaces \\\n"],
  ],
  "implementing-policy-as-code-with-open-policy-agent": ["corrected Conftest commands that skipped every policy and still passed, and updated the policy syntax",
    ["conftest test deployment.yaml --policy policies/ --output json", "# (without --all-namespaces, Conftest only runs policies in the package \"main\")\nconftest test deployment.yaml --policy policies/ --all-namespaces --output json"],
    ["conftest test terraform/main.tf --policy policies/terraform/ --parser hcl2", "conftest test terraform/main.tf --policy policies/terraform/ --all-namespaces --parser hcl2"],
    ["conftest test Dockerfile --policy policies/docker/", "conftest test Dockerfile --policy policies/docker/ --all-namespaces"],
    ["--policy policies/kubernetes/ --output json", "--policy policies/kubernetes/ --all-namespaces --output json"],
    ["conftest test terraform/*.tf --policy policies/terraform/ --parser hcl2", "conftest test terraform/*.tf --policy policies/terraform/ --all-namespaces --parser hcl2"],
    ["package kubernetes\n\ndeny[msg] {\n", "package kubernetes\n\nimport rego.v1\n\ndeny contains msg if {\n"],
    ["}\n\ndeny[msg] {\n  input.kind == \"Deployment\"\n", "}\n\ndeny contains msg if {\n  input.kind == \"Deployment\"\n"],
  ],
  "implementing-aqua-security-for-container-scanning": ["corrected a policy rule that could never match, and added how to run it",
    ["package trivy\n\ndeny[msg] {\n", "# Run it with Conftest on Trivy's results:\n#   trivy image --format json -o results.json myapp:latest\n#   conftest test results.json --policy .trivy --namespace trivy\npackage trivy\n\nimport rego.v1\n\ndeny contains msg if {\n"],
    ["deny[msg] {\n    input.Results[_].Vulnerabilities[vuln]\n", "deny contains msg if {\n    vuln := input.Results[_].Vulnerabilities[_]\n"],
  ],
  "correlating-security-events-in-qradar": ["corrected QRadar searches that only covered the last 5 minutes or used tables and functions that don't exist",
    ["ORDER BY startTime ASC\nLIMIT 500\n", "ORDER BY startTime ASC\nLIMIT 500\nLAST 24 HOURS\n"],
    ["WHERE sourceIP = '192.168.1.105'\n  AND startTime > NOW() - 24*60*60*1000\nORDER BY startTime ASC\nLIMIT 1000\n", "WHERE sourceIP = '192.168.1.105'\nORDER BY startTime ASC\nLIMIT 1000\nLAST 24 HOURS\n"],
    [`SELECT e.sourceIP, e.destinationIP, e.username,
       QIDNAME(e.qid) AS event_name,
       e.eventCount,
       f.sourceBytes, f.destinationBytes
FROM events e
LEFT JOIN flows f ON e.sourceIP = f.sourceIP
  AND e.destinationIP = f.destinationIP
  AND f.startTime BETWEEN e.startTime AND e.startTime + 300000
WHERE e.category = 'Authentication'
  AND e.sourceIP IN (
    SELECT sourceIP FROM events
    WHERE QIDNAME(qid) = 'Authentication Failure'
      AND startTime > NOW() - 3600000
    GROUP BY sourceIP
    HAVING COUNT(*) > 20
  )
  AND e.startTime > NOW() - 3600000
ORDER BY e.startTime ASC
`, `-- 1. Find sources with more than 20 failed logins
SELECT sourceIP, COUNT(*) AS failures
FROM events
WHERE QIDNAME(qid) = 'Authentication Failure'
GROUP BY sourceIP
HAVING failures > 20
ORDER BY failures DESC
LAST 1 HOURS

-- 2. For each one, see where it connected (run as a separate search)
SELECT destinationIP, destinationPort,
       SUM(sourceBytes) AS bytes_out,
       SUM(destinationBytes) AS bytes_in,
       COUNT(*) AS flow_count
FROM flows
WHERE sourceIP = '192.168.1.105'
GROUP BY destinationIP, destinationPort
ORDER BY flow_count DESC
LAST 1 HOURS
`],
    [`SELECT sourceIP, destinationIP,
       SUM(sourceBytes) AS total_bytes_out,
       COUNT(*) AS flow_count
FROM flows
WHERE sourceIP IN (
    SELECT sourceIP FROM events
    WHERE QIDNAME(qid) ILIKE '%DNS%'
      AND destinationIP NOT IN (
        SELECT ip FROM reference_data.sets('Internal_DNS_Servers')
      )
      AND startTime > NOW() - 86400000
    GROUP BY sourceIP
    HAVING COUNT(*) > 500
  )
  AND destinationPort NOT IN (80, 443, 53)
  AND startTime > NOW() - 86400000
GROUP BY sourceIP, destinationIP
HAVING SUM(sourceBytes) > 104857600
ORDER BY total_bytes_out DESC
`, `-- 1. Find hosts sending many DNS queries to servers that aren't yours
SELECT sourceIP, COUNT(*) AS dns_events
FROM events
WHERE QIDNAME(qid) ILIKE '%DNS%'
  AND NOT REFERENCESETCONTAINS('Internal_DNS_Servers', destinationIP)
GROUP BY sourceIP
HAVING dns_events > 500
ORDER BY dns_events DESC
LAST 24 HOURS

-- 2. Find large outbound transfers, and look for the same hosts (run as a separate search)
SELECT sourceIP, destinationIP,
       SUM(sourceBytes) AS total_bytes_out,
       COUNT(*) AS flow_count
FROM flows
WHERE NOT (destinationPort = 80 OR destinationPort = 443 OR destinationPort = 53)
GROUP BY sourceIP, destinationIP
HAVING total_bytes_out > 104857600
ORDER BY total_bytes_out DESC
LAST 24 HOURS
`],
    ["-- Find top false positive generators\n", "-- Find what generates the most events in an offense that was closed as a false positive\n"],
    ["       COUNT(DISTINCT sourceIP) AS unique_sources\n", "       UNIQUECOUNT(sourceIP) AS unique_sources\n"],
    [`WHERE INOFFENSE(
    SELECT offenseId FROM offenses
    WHERE status = 'CLOSED'
      AND closeReason = 'False Positive'
      AND startTime > NOW() - 30*24*60*60*1000
  )
GROUP BY qid, logSourceId
ORDER BY event_count DESC
LIMIT 20
`, `WHERE INOFFENSE(12345)
GROUP BY qid, logSourceId
ORDER BY event_count DESC
LIMIT 20
LAST 720 HOURS
`],
    [`\`\`\`sql
-- Active offenses by category
SELECT offenseType, status, COUNT(*) AS offense_count,
       AVG(magnitude) AS avg_magnitude
FROM offenses
WHERE status = 'OPEN'
GROUP BY offenseType, status
ORDER BY offense_count DESC

-- Mean time to close offenses
SELECT DATEFORMAT(startTime, 'yyyy-MM-dd') AS day,
       AVG(closeTime - startTime) / 60000 AS avg_close_minutes,
       COUNT(*) AS closed_count
FROM offenses
WHERE status = 'CLOSED'
  AND startTime > NOW() - 30*24*60*60*1000
GROUP BY DATEFORMAT(startTime, 'yyyy-MM-dd')
ORDER BY day
\`\`\``, `AQL only searches events and flows, so get offenses from the QRadar API:

\`\`\`bash
# Active offenses by type
curl -s -G "https://qradar.example.com/api/siem/offenses" \\
  -H "SEC: YOUR_API_TOKEN" \\
  --data-urlencode "filter=status=OPEN" \\
  | jq 'group_by(.offense_type) | map({offense_type: .[0].offense_type, count: length, avg_magnitude: (map(.magnitude) | add / length)})'

# Mean time to close offenses, in minutes
curl -s -G "https://qradar.example.com/api/siem/offenses" \\
  -H "SEC: YOUR_API_TOKEN" \\
  --data-urlencode "filter=status=CLOSED" \\
  | jq 'map((.close_time - .start_time) / 60000) | if length > 0 then add / length else 0 end'
\`\`\``],
    ["query language for searching events, flows, and offenses |", "query language for searching events and flows |"],
  ],
  "performing-cloud-asset-inventory-with-cartography": ["corrected graph queries that used relationships and properties that don't exist, so they found nothing",
    ["RETURN user.name, user.arn, policy.name, user.password_last_used\n", "RETURN user.name, user.arn, policy.name, user.passwordlastused\n"],
    ["      -[:MEMBER_OF_EC2_SECURITY_GROUP_RULE]->(rule:IpRule)\n", "      <-[:MEMBER_OF_EC2_SECURITY_GROUP]-(rule:IpPermissionInbound)<-[:MEMBER_OF_IP_RULE]-(range:IpRange)\n"],
    ["  AND '0.0.0.0/0' IN rule.ipranges\n", "  AND range.range = '0.0.0.0/0'\n"],
    ["MATCH (role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(principal:AWSPrincipal)\n", "MATCH (account:AWSAccount)-[:RESOURCE]->(role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(principal:AWSPrincipal)\n"],
    ["  AND NOT principal.arn CONTAINS role.accountid\n", "  AND NOT principal.arn CONTAINS account.id\n"],
    [`MATCH path = (instance:EC2Instance)-[:STS_ASSUME_ROLE_ALLOWS|MEMBER_OF_EC2_SECURITY_GROUP|
  POLICY|INSTANCE_PROFILE*1..5]->(bucket:S3Bucket)
`, `// CAN_READ comes from Cartography's permission mapping
MATCH path = (instance:EC2Instance)-[:ASSUMES|STS_ASSUMEROLE_ALLOW*1..3]->(:AWSRole)-[:CAN_READ]->(bucket:S3Bucket)
`],
    [`WHERE role.last_used IS NULL
   OR role.last_used < datetime().epochMillis - (90 * 24 * 60 * 60 * 1000)
RETURN role.name, role.arn, role.last_used
ORDER BY role.last_used
`, `// Oldest first. Roles with no recorded use come last
RETURN role.name, role.arn, role.last_authenticated
ORDER BY role.last_authenticated
`],
    ["(func:AWSLambda)-[:STS_ASSUME_ROLE_ALLOWS]->", "(func:AWSLambda)-[:STS_ASSUMEROLE_ALLOW]->"],
    ["MATCH (vpc:AWSVpc)-[:RESOURCE]->(subnet:EC2Subnet)-[:MEMBER_OF_SUBNET]->(instance:EC2Instance)\n", "MATCH (vpc:AWSVpc)<-[:MEMBER_OF_AWS_VPC]-(subnet:EC2Subnet)<-[:PART_OF_SUBNET]-(instance:EC2Instance)\n"],
  ],
  "implementing-velociraptor-for-ir-collection": ["corrected Velociraptor artifacts, options and monitoring commands that don't exist",
    ["  IDRegex=\"4624", "  IdRegex=\"4624"],
    ["Artifact.Windows.Forensics.UserAssist()", "Artifact.Windows.Registry.UserAssist()"],
    ["  MFTFilename=\"C:/$MFT\",\n  FileRegex=\".(exe|dll|ps1|bat|cmd)$\"\n", "  MFTDrive=\"C:\",\n  FileRegex=\"\\\\.(exe|dll|ps1|bat|cmd)$\"\n"],
    ["Artifact.Windows.Network.DNSCache()", "Artifact.Windows.System.DNSCache()"],
    ["Artifact.Windows.Forensics.PowerShellHistory()", "Artifact.Windows.System.Powershell.PSReadline()"],
    ["Artifact.Windows.System.StartupItems()", "Artifact.Windows.Sys.StartupItems()"],
    ["-- Collect auth logs\nSELECT * FROM Artifact.Linux.Sys.AuthLogs()", "-- Collect SSH logins from the auth logs\nSELECT * FROM Artifact.Linux.Syslog.SSHLogin()"],
    ["Artifact.Linux.Forensics.BashHistory()", "Artifact.Linux.Sys.BashHistory()"],
    ["Artifact.Linux.Services()", "Artifact.Linux.Sys.Services()"],
    [`SELECT * FROM Artifact.Windows.KapeFiles.Targets(
  Device="C:",
  _AllFiles=FALSE,
  _EventLogs=TRUE,
  _Prefetch=TRUE,
  _RegistryHives=TRUE,
  _WebBrowsers=TRUE,
  _WindowsTimeline=TRUE
)
`, `-- Import it first from https://triage.velocidex.com/docs/windows.triage.targets/
-- To choose what it collects, set its targets in the GUI (New Collection)
SELECT * FROM Artifact.Windows.Triage.Targets()
`],
    ["  Hashes=\"e99a18c428cb38d5f260853678922e03\"\n", "  TargetGlob=\"C:/Users/**/*.exe\",\n  MD5List=\"e99a18c428cb38d5f260853678922e03\"\n"],
    ["SELECT * FROM Artifact.Server.Import.SigmaRules()", "-- (upload your rules as SigmaRuleFile, or pass them in InlineSigmaRules)\nSELECT * FROM Artifact.Windows.Sigma.EventLogs()"],
    ["WHERE RemoteAddr =~ ", "WHERE `Raddr.IP` =~ "],
    ["SELECT * FROM watch_directory(path=\"C:/Windows/Temp/\")", "SELECT * FROM watch_usn(device=\"C:\")\nWHERE OSPath =~ \"Windows.Temp\""],
    ["SELECT * FROM watch_registry(key=\"HKLM/SOFTWARE/Microsoft/Windows/CurrentVersion/Run/**\")", `SELECT * FROM diff(
  query={
    SELECT str(str=OSPath) AS Key, Data
    FROM glob(globs="HKEY_LOCAL_MACHINE/SOFTWARE/Microsoft/Windows/CurrentVersion/Run/*", accessor="registry")
  },
  key="Key", period=60)`],
  ],
  "fleet-hunting-with-velociraptor": ["corrected the name of a Velociraptor artifact",
    ["Windows.Detection.Powershell", "Windows.EventLogs.PowershellScriptblock", true],
  ],
  "performing-network-traffic-analysis-with-zeek": ["corrected Zeek scripts that were loaded from the wrong place, which stopped Zeek from starting",
    ["@load base/files/hash-all-files\n@load base/files/extract-all-files\n", "@load policy/frameworks/files/hash-all-files\n@load policy/frameworks/files/extract-all-files\n"],
    ["@load policy/protocols/http/detect-sqli\n", "@load policy/protocols/http/detect-sql-injection\n"],
    ["# Enable JA3 fingerprinting\n@load policy/protocols/ssl/ja3\n", "# Enable JA3 fingerprinting (an add-on: run \"zkg install ja3\" first)\n@load packages\n"],
  ],
  "detecting-lateral-movement-with-zeek": ["corrected a Zeek script that waited for an event that doesn't exist",
    ["event ntlm_log(rec: NTLM::Info) {\n", "event ntlm_authenticate(c: connection, request: NTLM::Authenticate) {\n"],
    ["    if ( ! rec?$username || rec$username == \"-\" )\n", "    if ( ! request?$user_name || request$user_name == \"\" )\n"],
    ["    if ( rec$username !in ntlm_tracker )\n        ntlm_tracker[rec$username] = set();\n", "    if ( request$user_name !in ntlm_tracker )\n        ntlm_tracker[request$user_name] = set();\n"],
    ["    add ntlm_tracker[rec$username][rec$id$resp_h];\n", "    add ntlm_tracker[request$user_name][c$id$resp_h];\n"],
    ["    if ( |ntlm_tracker[rec$username]| >= spray_threshold )\n", "    if ( |ntlm_tracker[request$user_name]| >= spray_threshold )\n"],
    ["rec$username, |ntlm_tracker[rec$username]|),\n", "request$user_name, |ntlm_tracker[request$user_name]|),\n"],
    ["                $sub=rec$username,\n                $conn=rec$id]);\n", "                $sub=request$user_name,\n                $conn=c]);\n"],
  ],
  "implementing-data-loss-prevention-with-microsoft-purview": ["corrected Microsoft Purview commands that used options that don't exist",
    [`    -HeaderEnabled $true \`
    -HeaderText "CONFIDENTIAL - FINANCE" \`
    -HeaderFontSize 10 \`
    -HeaderFontColor "#FF0000" \`
    -HeaderAlignment "Center" \`
    -FooterEnabled $true \`
    -FooterText "This document contains confidential financial information" \`
    -WatermarkEnabled $true \`
    -WatermarkText "CONFIDENTIAL" \`
    -WatermarkFontSize 36
`, `    -ApplyContentMarkingHeaderEnabled $true \`
    -ApplyContentMarkingHeaderText "CONFIDENTIAL - FINANCE" \`
    -ApplyContentMarkingHeaderFontSize 10 \`
    -ApplyContentMarkingHeaderFontColor "#FF0000" \`
    -ApplyContentMarkingHeaderAlignment "Center" \`
    -ApplyContentMarkingFooterEnabled $true \`
    -ApplyContentMarkingFooterText "This document contains confidential financial information" \`
    -ApplyWaterMarkingEnabled $true \`
    -ApplyWaterMarkingText "CONFIDENTIAL" \`
    -ApplyWaterMarkingFontSize 36
`],
    ["    -EndpointDlpLocation \"All\"\n", "    -AddEndpointDlpLocation \"All\"\n"],
    ["@{Setting=\"CopyToRemovableMedia\"; Value=\"Block\"}", "@{Setting=\"RemovableMedia\"; Value=\"Block\"}"],
    ["@{Setting=\"CopyToNetworkShare\"; Value=\"Audit\"}", "@{Setting=\"NetworkShare\"; Value=\"Audit\"}"],
    ["@{Setting=\"CopyToClipboard\"; Value=\"Block\"}", "@{Setting=\"CopyPaste\"; Value=\"Block\"}"],
    ["      @{Setting=\"Print\"; Value=\"Warn\"},\n      @{Setting=\"UploadToCloudService\"; Value=\"Block\"},\n      @{Setting=\"UnallowedBluetoothApp\"; Value=\"Block\"}\n", "      @{Setting=\"Print\"; Value=\"Warn\"}\n      # Set cloud upload and Bluetooth limits for this rule in the Purview portal\n"],
    // The groups are set in the portal: Microsoft doesn't document their PowerShell syntax.
    (text) => text.replace(/^  Set-PolicyConfig -EndpointDlpGlobalSettings `\n    -(\w+) @\(\n(?:.*\n)*?    \)$/gm, (_, name) => ({
      UnallowedApps: `  Set-PolicyConfig -EndpointDlpGlobalSettings @(
    @{Setting="UnallowedBrowser"; Value="Chrome"; Executable="chrome.exe"},
    @{Setting="UnallowedBrowser"; Value="Firefox"; Executable="firefox.exe"},
    @{Setting="UnallowedApp"; Value="Personal Dropbox"; Executable="Dropbox.exe"}
  )`,
      UnallowedBluetoothApps: "  # In the Purview portal: Settings > Data loss prevention > Endpoint DLP settings\n  #   Unallowed Bluetooth apps: add fsquirt.exe",
      NetworkShareGroups: "  # In the same portal page, Network share groups: add \\\\server01\\approved$ and \\\\server02\\secure$",
      SensitiveServiceDomains: "  # In the same portal page, Browser and domain restrictions to sensitive data > Service domains:\n  #   Block dropbox.com, box.com and drive.google.com",
      RemovableMediaGroups: "  # In the Purview portal: Settings > Data loss prevention > Endpoint DLP settings\n  #   Removable USB device groups: add vendor ID 0781, product ID 5583 (SanDisk Extreme)",
      PrinterGroups: "  # In the same portal page, Printer groups: add your corporate printers by name",
    })[name]),
    ["    -ExchangeLocation \"All\" `\n    -Mode \"TestWithNotifications\" `\n    -Comment \"Automatically labels", "    -ExchangeLocation \"All\" `\n    -ApplySensitivityLabel \"Confidential-Finance\" `\n    -Mode \"TestWithNotifications\" `\n    -Comment \"Automatically labels"],
    ["    -OneDriveLocation \"All\" `\n    -Mode \"TestWithNotifications\"\n\n  New-Auto", "    -OneDriveLocation \"All\" `\n    -ApplySensitivityLabel \"Confidential-Finance\" `\n    -Mode \"TestWithNotifications\"\n\n  New-Auto"],
    ["-SensitiveInformationType @{", "-ContentContainsSensitiveInformation @{", true],
    ["    -WorkloadDomain \"Exchange\" `\n    -ApplySensitivityLabel \"Confidential-Finance\"\n", "    -Workload \"Exchange\"\n"],
    ["    -WorkloadDomain \"SharePoint\" `\n    -ApplySensitivityLabel \"Confidential-Finance\"\n", "    -Workload \"SharePoint\"\n"],
  ],
  "implementing-cloud-dlp-for-data-protection": ["corrected Microsoft Purview commands that used options and line endings PowerShell doesn't accept",
    (text) => text.replace(/```powershell\n# Connect to Microsoft Purview[\s\S]*?```/, (block) => block
      .replace(/ \\\n/g, " `\n")
      .replace("  -OneDriveLocation All `\n  -Mode Enable", "  -OneDriveLocation All `\n  -ApplySensitivityLabel \"Confidential-PII\" `\n  -Mode TestWithoutNotifications")
      .replace("  } `\n  -ApplySensitivityLabel \"Confidential-PII\"\n", "  } `\n  -Workload \"Exchange, SharePoint, OneDriveForBusiness\"\n")),
  ],
  "detecting-living-off-the-land-attacks": ["replaced an AppLocker option that doesn't exist",
    [`# Create AppLocker rules to restrict certutil to admin-only
$rule = New-AppLockerPolicy -RuleType Publisher -RuleNamePrefix "Block" \`
    -FileInformation "C:\\Windows\\System32\\certutil.exe" \`
    -User "S-1-1-0" -Deny
`, `# Create a rule that blocks certutil for everyone, administrators included.
# New-AppLockerPolicy only makes Allow rules, so change the action in the XML.
# Keep AppLocker's default Allow rules, or everything else is blocked too.
Get-AppLockerFileInformation -Path "C:\\Windows\\System32\\certutil.exe" |
    New-AppLockerPolicy -RuleType Publisher -RuleNamePrefix "Block" -User "S-1-1-0" -Xml |
    ForEach-Object { $_ -replace 'Action="Allow"', 'Action="Deny"' } |
    Out-File AppLocker_Block_Certutil.xml
# Review the file, test it in audit mode, then run:
#   Set-AppLockerPolicy -XmlPolicy AppLocker_Block_Certutil.xml -Merge
`],
  ],
  "deploying-osquery-for-endpoint-monitoring": ["corrected a query that only checked one user's SSH keys",
    ["SELECT * FROM authorized_keys WHERE NOT key LIKE '%admin-team%';", "SELECT u.username, ak.* FROM users u CROSS JOIN authorized_keys ak USING (uid)\nWHERE ak.comment NOT LIKE '%admin-team%';"],
  ],
  "implementing-cloud-trail-log-analysis": ["added the input format that Athena needs to read CloudTrail files",
    ["ROW FORMAT SERDE 'org.apache.hive.hcatalog.data.JsonSerDe'\n", "ROW FORMAT SERDE 'org.apache.hive.hcatalog.data.JsonSerDe'\nSTORED AS INPUTFORMAT 'com.amazon.emr.cloudtrail.CloudTrailInputFormat'\nOUTPUTFORMAT 'org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat'\n"],
  ],
  "detecting-dependency-confusion": ["replaced pip settings that pip ignores, so packages still came from the public index",
    ["```toml\n# pyproject.toml (PEP 621 / pip >= 23): explicit index pinning\n[tool.pip]\nindex-url = \"https://artifactory.example.com/api/pypi/pypi-internal/simple/\"\n", "```ini\n# pip.conf (Windows: pip.ini). pip doesn't read its index from pyproject.toml\n[global]\nindex-url = https://artifactory.example.com/api/pypi/pypi-internal/simple/\n"],
  ],
  "implementing-api-abuse-detection-with-rate-limiting": ["made nginx send the Retry-After header with 429 responses",
    ["        add_header Retry-After 30;\n        add_header X-RateLimit-Limit $limit_req_status;\n", "        add_header Retry-After 30 always;   # without \"always\", nginx leaves it out of error responses\n"],
  ],
  "performing-threat-hunting-with-elastic-siem": ["corrected a query that could never match, because process events have no source address",
    ["sequence by source.ip with maxspan=1m\n", "sequence by host.name with maxspan=1m\n"],
  ],
  "performing-threat-hunting-with-yara-rules": ["corrected two YARA rules that didn't compile",
    ["        $uri3 = \"/wp-includes/\" ascii\n\n        // PE characteristics\n        $mz = \"MZ\" at 0\n", "        $uri3 = \"/wp-includes/\" ascii\n\n"],
    ["        $mz and\n        filesize < 2MB and\n", "        uint16(0) == 0x5A4D and\n        filesize < 2MB and\n"],
    ["($export1 and $decrypt_loop)", "(any of ($export*) and $decrypt_loop)"],
    ["math.entropy(section.offset, section.size) > 7.2", "math.entropy(section.raw_data_offset, section.raw_data_size) > 7.2"],
    ["            section.size > 1024\n", "            section.raw_data_size > 1024\n"],
  ],
  "performing-malware-triage-with-yara": ["corrected a YARA rule that didn't compile",
    ["($mutex or $campaign) and     // Campaign identifier", "($mutex or $campaign or $reg) and  // Campaign identifier"],
  ],
  "performing-malware-ioc-extraction": ["corrected a YARA rule that didn't compile",
    ["rule Packed_Binary {\n", "import \"pe\"\nimport \"math\"\n\nrule Packed_Binary {\n"],
    ["            section.entropy >= 7.0\n", "            math.entropy(section.raw_data_offset, section.raw_data_size) >= 7.0\n"],
  ],
  "analyzing-command-and-control-communication": [`escaped a semicolon in a Suricata rule; ${JOIN}`,
    ["(compatible; MSIE 10.0)\";", "(compatible\\; MSIE 10.0)\";"],
    joinRules,
  ],
  "detecting-attacks-on-scada-systems": [`replaced Snort Modbus options with the ones Suricata uses; ${JOIN}`,
    ["# Deploy on IDS sensor monitoring OT network SPAN port\n", "# Deploy on IDS sensor monitoring OT network SPAN port\n" + MODBUS_OFF],
    [`modbus_func:!read_coils; modbus_func:!read_discrete_inputs;
  modbus_func:!read_holding_registers; modbus_func:!read_input_registers;`, "modbus:access write;"],
    ["modbus_func:diagnostics;", "modbus:function 8;"],
    ["modbus_unit_id:0;", "modbus:unit 0, access write;"],
    joinRules,
  ],
  "detecting-modbus-command-injection-attacks": [`replaced Snort Modbus options with the ones Suricata uses; ${JOIN}`,
    ["# Suricata IDS Rules for Modbus Command Injection Detection\n", "# Suricata IDS Rules for Modbus Command Injection Detection\n" + MODBUS_OFF],
    ["modbus_func:write_single_coil;", "modbus:access write;"],
    ["modbus_func:write_multiple_registers;", "modbus:function 16;", true],
    ["modbus_func:diagnostics;", "modbus:function 8;"],
    ["modbus_unit_id:0;", "modbus:unit 0, access write;"],
    joinRules,
  ],
  "detecting-lateral-movement-in-network": ["rewrote a Sigma rule that ignored its own threshold, and corrected the commands that convert it; corrected the names of a Zeek script and a Velociraptor artifact",
    ["@load policy/protocols/smb\n", "@load policy/protocols/smb/log-cmds\n"],
    ["# velociraptor artifact collect Windows.KapeFiles.Targets --target BasicCollection", "# velociraptor artifacts collect Windows.Triage.Targets --output evidence.zip"],
    ["pip3 install sigma-cli\n", "pip3 install sigma-cli pySigma-backend-splunk pySigma-backend-elasticsearch\n"],
    ["title: Pass-the-Hash Lateral Movement Detection\n", "title: NTLM Network Logon\nname: ntlm_network_logon\n"],
    ["description: Detects network logon with NTLM authentication to multiple hosts\n", "description: A network logon that used NTLM authentication\n"],
    [`    condition: selection and not filter
    timeframe: 15m
    count:
        field: ComputerName
        min: 3
        group-by: TargetUserName
level: high
tags:
    - attack.lateral_movement
    - attack.t1550.002
EOF`, `    condition: selection and not filter
level: informational
---
title: Pass-the-Hash Lateral Movement Detection
status: experimental
description: Detects one account using NTLM network logons to reach several hosts
correlation:
    type: value_count
    rules:
        - ntlm_network_logon
    group-by:
        - TargetUserName
    timespan: 15m
    condition:
        field: ComputerName
        gte: 3
level: high
tags:
    - attack.lateral_movement
    - attack.t1550.002
EOF`],
    ["sigma convert -t splunk lateral_movement_pth.yml", "sigma convert -t splunk -p splunk_windows lateral_movement_pth.yml"],
    ["sigma convert -t elasticsearch lateral_movement_pth.yml", "sigma convert -t esql -p ecs_windows lateral_movement_pth.yml"],
  ],
  "operationalizing-misp-threat-feeds": ["corrected a Sigma target name",
    ["sigma convert -t elasticsearch misp_domains.yml > misp_domains.eql", "sigma convert -t eql -p ecs_windows misp_domains.yml > misp_domains.eql"],
  ],
  "building-soc-playbook-for-ransomware": [KRBTGT,
    [`Reset-KrbtgtKeys -Server "DC-PRIMARY" -Force`, RESET],
  ],
  "eradicating-malware-from-infected-systems": [KRBTGT,
    [`Reset-KrbtgtPassword -DomainController DC01
# Wait 12+ hours, then reset again
Reset-KrbtgtPassword -DomainController DC01`,
    `${RESET}
# Wait 12+ hours, check that every domain controller has the change (repadmin /replsummary),
# then run the same command once more`],
  ],
  "implementing-disk-encryption-with-bitlocker": ["corrected how to turn on auto-unlock for data drives",
    ["  -RecoveryPasswordProtector -AutoUnlockEnabled", `  -RecoveryPasswordProtector

# Unlock the data drive automatically (the Windows drive must be encrypted first)
Enable-BitLockerAutoUnlock -MountPoint "D:"`],
  ],
  "detecting-oauth-token-theft": ["corrected the command that lists mail forwarding rules",
    ["Get-MgUserMailFolderRule", "Get-MgUserMailFolderMessageRule"],
  ],
  // Search queries
  "implementing-alert-fatigue-reduction": ["corrected Splunk searches that used dedup with an option it doesn't have",
    ["| dedup src, rule_name span=300\n", "| bin span=5m _time AS window\n| dedup src, rule_name, window\n"],
    ["| notable\n| dedup src, dest, rule_name span=3600\n", "| `notable`\n| bin span=1h _time AS window\n| dedup src, dest, rule_name, window\n"],
  ],
  "triaging-security-alerts-in-splunk": ["corrected a Splunk command name",
    ["| addtotal\n", "| addcoltotals\n"],
  ],
  "detecting-entra-offensive-tools-in-graph-logs": [COLUMNS,
    ["by UserId, AppId, CallerIpAddress, bin(TimeGenerated, 10m)\n| where Reads > 200", "by UserId, AppId, IPAddress, bin(TimeGenerated, 10m)\n| where Reads > 200"],
  ],
  "detecting-cryptomining-in-cloud": [COLUMNS,
    ["sum(BytesSent_d)", "sum(OutboundBytes_d)"],
  ],
  "deploying-active-directory-honeytokens": [COLUMNS,
    [`| where EventID == 4769
| where ServiceName in ("svc_sqlbackup_legacy", "svc_exchange_legacy")`, `| where EventID == 4769
${EVENT_DATA}
| where ServiceName in ("svc_sqlbackup_legacy", "svc_exchange_legacy")`],
    ["| project TimeGenerated, Computer, Account, ServiceName, IpAddress, TicketEncryptionType", "| project TimeGenerated, Computer, TargetUserName, ServiceName, IpAddress, TicketEncryptionType"],
  ],
  "detecting-golden-ticket-attacks-in-kerberos-logs": [COLUMNS,
    [`| where EventID == 4769
| where TicketEncryptionType == "0x17"`, `| where EventID == 4769
${EVENT_DATA}
| where TicketEncryptionType == "0x17"`],
  ],
  // Detection rules
  "detecting-command-and-control-over-dns": ["corrected Suricata rules that looked for the DNS record type inside the domain name, so they could never match",
    ["# DNS Tunneling and C2 Detection Rules\n", "# DNS Tunneling and C2 Detection Rules\n# dns.rrtype needs Suricata 8 or later\n"],
    [`dns_query; content:"|00 0a|"; \\`, "dns.rrtype:10; \\"],
    [`dns_query; content:"|00 10|"; \\`, "dns.rrtype:16; \\", true],
  ],
  "detecting-ntlm-relay-with-event-correlation": [SIGMA,
    ["title: Potential Responder LLMNR/NBT-NS Poisoning Activity\n", "title: LLMNR or NBT-NS Traffic Allowed\nname: llmnr_nbtns_traffic\n"],
    [`    condition: selection | count(src_ip) by dst_ip > 5
    timeframe: 5m
level: high
`, `    condition: selection
level: informational
`],
    [`    - Network discovery tools performing name resolution
`, `    - Network discovery tools performing name resolution
---
title: Potential Responder LLMNR/NBT-NS Poisoning Activity
status: experimental
correlation:
    type: value_count
    rules:
        - llmnr_nbtns_traffic
    group-by:
        - dst_ip
    timespan: 5m
    condition:
        field: src_ip
        gt: 5
level: high
`],
  ],
  "hunting-for-beaconing-with-frequency-analysis": [SIGMA,
    [`title: Potential C2 Beaconing Pattern Detected
status: experimental
`, `title: Proxy Connection to an External Address
name: external_proxy_connection
status: experimental
`],
    [`    selection:
        dst_ip|cidr: '!10.0.0.0/8'
    timeframe: 24h
    condition: selection | count(dst) by src_ip > 50
level: medium
`, `    internal:
        dst_ip|cidr:
            - '10.0.0.0/8'
            - '172.16.0.0/12'
            - '192.168.0.0/16'
    condition: not internal
level: informational
---
title: Potential C2 Beaconing Pattern Detected
status: experimental
correlation:
    type: event_count
    rules:
        - external_proxy_connection
    group-by:
        - src_ip
        - dst_ip
    timespan: 24h
    condition:
        gt: 50
level: medium
`],
  ],
  "hunting-for-dcom-lateral-movement": [SIGMA,
    ["title: DCOM Process Inbound RPC Connection Followed by Process Creation\n", "title: Inbound RPC Endpoint Mapper Connection\nname: inbound_rpc_connection\n"],
    [`description: >
  Correlates Sysmon Event ID 3 (Network Connection) on port 135 with
  subsequent Event ID 1 (Process Create) from DCOM parent processes
  (mmc.exe, dllhost.exe, explorer.exe) within a short time window.
`, ""],
    [`        Initiated: 'false'
    process_creation:
        EventID: 1
`, `        Initiated: 'false'
    condition: network_connection
level: informational
---
title: Process Started by a DCOM Host Process
name: dcom_child_process
status: experimental
logsource:
    product: windows
    service: sysmon
detection:
    process_creation:
        EventID: 1
`],
    [`    timeframe: 30s
    condition: network_connection | near process_creation
level: high
`, `    condition: process_creation
level: informational
---
title: DCOM Process Inbound RPC Connection Followed by Process Creation
status: experimental
description: >
  Correlates Sysmon Event ID 3 (Network Connection) on port 135 with
  subsequent Event ID 1 (Process Create) from DCOM parent processes
  (mmc.exe, dllhost.exe, svchost.exe) within a short time window.
correlation:
    type: temporal_ordered
    rules:
        - inbound_rpc_connection
        - dcom_child_process
    group-by:
        - Computer
    timespan: 30s
level: high
`],
  ],
  "implementing-siem-correlation-rules-for-apt": [SIGMA,
    ["title: PsExec Lateral Movement Detection\nlogsource:\n", "title: PsExec Pipe Created\nname: psexec_pipe_created\nlogsource:\n"],
    [`    PipeName|startswith: '\\PSEXESVC'
  service_installed:
    EventID: 7045
    ServiceFileName|contains: 'PSEXESVC'
  timeframe: 5m
  condition: pipe_created | near service_installed
level: high
`, `    PipeName|startswith: '\\PSEXESVC'
  condition: pipe_created
level: informational
---
title: PsExec Service Installed
name: psexec_service_installed
logsource:
  product: windows
  service: system
detection:
  service_installed:
    EventID: 7045
    ImagePath|contains: 'PSEXESVC'
  condition: service_installed
level: informational
---
title: PsExec Lateral Movement Detection
correlation:
  type: temporal
  rules:
    - psexec_pipe_created
    - psexec_service_installed
  group-by:
    - Computer
  timespan: 5m
level: high
`],
  ],
  "detecting-azure-service-principal-abuse": ["replaced a Microsoft Graph command and a Sentinel column name that don't exist",
    ["ResourceDisplayName, Status.errorCode", "ResourceDisplayName, ResultType"],
    ["Get-MgServicePrincipalPasswordCredential -ServicePrincipalId $sp.Id", "$sp.PasswordCredentials"],
  ],
  "implementing-cloud-vulnerability-posture-management": ["corrected a Prowler check name",
    ["ec2_sg_open_to_internet", "ec2_securitygroup_allow_ingress_from_internet_to_any_port"],
  ],
  "analyzing-bootkit-and-rootkit-samples": [VOL,
    ["vol3 -f memory.dmp windows.idt", IDT],
  ],
  "analyzing-memory-dumps-with-volatility": [`${VOL}; moved options to where Volatility accepts them`,
    ["vol3 -f memory.dmp windows.pslist --output csv >", "vol3 -r csv -f memory.dmp windows.pslist >"],
    ["vol3 -f memory.dmp windows.netscan --output csv >", "vol3 -r csv -f memory.dmp windows.netscan >"],
    ["windows.hollowfind", "windows.hollowprocesses"],
    ["# Extract clipboard contents\nvol3 -f memory.dmp windows.clipboard", CLIPBOARD],
    ["yarascan.YaraScan --yara-file malware_rules.yar --pid 2184", "windows.vadyarascan --yara-file malware_rules.yar --pid 2184"],
  ],
  "conducting-memory-forensics-with-volatility": [VOL,
    ["windows.yarascan --yara-file", "yarascan.YaraScan --yara-file"],
    ["# Extract clipboard contents\nvol -f memory.raw windows.clipboard", CLIPBOARD],
  ],
  "detecting-process-injection-techniques": [VOL,
    ["windows.hollowfind", "windows.hollowprocesses"],
    ["Detection: hollowfind plugin", "Detection: hollowprocesses plugin"],
    ["yarascan.YaraScan --pid 852", "windows.vadyarascan --pid 852"],
  ],
  "detecting-rootkit-activity": [VOL,
    ["# Check for Inline hooks (detour patching)\nvol3 -f memory.dmp windows.apihooks --pid 4  # System process",
      "# Check for hooked system call stubs in processes (Volatility 3 has no plugin for inline hooks in the kernel)\nvol3 -f memory.dmp windows.unhooked_system_calls"],
    ["vol3 -f memory.dmp windows.idt", IDT],
    ["windows.moddump --base", "windows.modules --base", true],
  ],
  "performing-memory-forensics-with-volatility3": [`${VOL}; moved options to where Volatility accepts them`,
    ["vol -f /cases/case-2024-001/memory/memory.raw windows.memmap --pid 4532 --dump \\\n   -o /cases/case-2024-001/analysis/dumps/", "mkdir -p /cases/case-2024-001/analysis/dumps\nvol -f /cases/case-2024-001/memory/memory.raw \\\n   -o /cases/case-2024-001/analysis/dumps/ windows.memmap --pid 4532 --dump"],
    ["vol -f /cases/case-2024-001/memory/memory.raw windows.dumpfiles --pid 4532 \\\n   -o /cases/case-2024-001/analysis/extracted/", "mkdir -p /cases/case-2024-001/analysis/extracted\nvol -f /cases/case-2024-001/memory/memory.raw \\\n   -o /cases/case-2024-001/analysis/extracted/ windows.dumpfiles --pid 4532"],
    ["# Search for plaintext strings in process memory\nvol -f /cases/case-2024-001/memory/memory.raw windows.strings --pid 4532 \\\n",
      "# Search for plaintext strings in process memory (list every string first, then match them to the process)\nstrings -a -t d /cases/case-2024-001/memory/memory.raw > /cases/case-2024-001/analysis/strings.txt\nstrings -a -t d -e l /cases/case-2024-001/memory/memory.raw >> /cases/case-2024-001/analysis/strings.txt\nvol -f /cases/case-2024-001/memory/memory.raw windows.strings --pid 4532 \\\n   --strings-file /cases/case-2024-001/analysis/strings.txt \\\n"],
    ["linux_mem.lime linux.info", "linux_mem.lime banners.Banners"],
    ["memory.raw yarascan \\\n   --yara-file /opt/yara-rules/malware_index.yar", "memory.raw yarascan.YaraScan \\\n   --yara-file /opt/yara-rules/malware_index.yar"],
    ["memory.raw yarascan \\\n   --yara-file /opt/yara-rules/apt_rules.yar --pid", "memory.raw windows.vadyarascan \\\n   --yara-file /opt/yara-rules/apt_rules.yar --pid"],
  ],
  "performing-memory-forensics-with-volatility3-plugins": [VOL,
    ["windows.yarascan", "yarascan.YaraScan", true],
  ],
  "analyzing-ransomware-encryption-mechanisms": [VOL,
    [`windows.yarascan --yara-rule "aes_key_schedule"`, "yarascan.YaraScan --yara-file aes_key_schedule.yar"],
  ],
  "detecting-bluetooth-low-energy-attacks": [FIELDS,
    ["btle.master_bd_addr", "btle.central_bd_addr"],
    ["btle.slave_bd_addr", "btle.peripheral_bd_addr"],
    ["btsmp.auth_req", "btsmp.authreq"],
  ],
  "performing-network-forensics-with-wireshark": [FIELDS,
    ["dns.qr == 0", "dns.flags.response == 0", true],
  ],
  "analyzing-network-traffic-of-malware": [`${FIELDS}; escaped a semicolon in a Suricata rule; ${JOIN}`,
    ["(compatible; MSIE 10.0)\"", "(compatible\\; MSIE 10.0)\""],
    joinRules,
    ["x509sat.utf8String", "x509sat.uTF8String"],
  ],
  "performing-post-quantum-cryptography-migration": [`${LABELS}; corrected the oqs-provider settings and group name`,
    asShell("# Scan TLS endpoints for quantum-vulnerable algorithms\npython"),
    asShell("# Assess crypto-agility readiness\npython"),
    asShell("# Test hybrid TLS support on target servers\npython"),
    asShell("# Test ML-KEM key encapsulation at all security levels\npython"),
    asShell("# Test ML-DSA digital signatures\npython"),
    asShell("# Generate complete migration roadmap\npython"),
    ["```bash\n# Configure oqs-provider\n# /etc/ssl/openssl-oqs.cnf\n[openssl_init]",
      "```ini\n# Configure oqs-provider\n# /etc/ssl/openssl-oqs.cnf\nopenssl_conf = openssl_init\n\n[openssl_init]"],
    ["oqsprovider.so\n\n# Test hybrid TLS\n", "oqsprovider.so\n```\n\n```bash\n# Test hybrid TLS\n"],
    ["-groups x25519_mlkem768", "-groups X25519MLKEM768"],
  ],
  "implementing-canary-tokens-for-network-intrusion": [LABELS,
    asShell("# Deploy a comprehensive canary token network\npython"),
    asShell("# Check for triggered alerts\npython"),
    asShell("# Create inventory of all deployed tokens\npython"),
  ],
  "performing-cloud-log-forensics-with-athena": [LABELS,
    asShell("# Quick-start: run the forensics agent for a full investigation\npython"),
  ],
  "implementing-epss-score-for-vulnerability-prioritization": ["updated the EPSS download address, which has moved",
    [`curl -s "https://epss.cyentia.com/`, `curl -sL "https://epss.empiricalsecurity.com/`],
    ["(https://epss.cyentia.com/)", "(https://epss.empiricalsecurity.com/)"],
  ],
  "conducting-post-incident-lessons-learned": ["corrected the command that combines the log files",
    [r`grep -E "timestamp|action|analyst" /var/log/ir/IR-2024-042/*.json | \
  python3 -m json.tool > compiled_actions.json`, "jq -s '.' /var/log/ir/IR-2024-042/*.json > compiled_actions.json"],
  ],
};

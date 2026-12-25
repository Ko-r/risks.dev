// Corrections from checking AWS and Azure values, Kubernetes files and Python samples
// (December 19, 2026). Merged by audit-fixes.mjs, which describes the format.
const r = String.raw;
const IMPORTS = "added imports that a Python sample needs to run";
const AWS = "corrected AWS options that would be rejected";
const add = (head, lines) => [IMPORTS, [head, `${lines}\n${head}`]];
const policy = (account, role, start, end) => [AWS, [
  `    "principalArn": "arn:aws:iam::${account}:role/${role}",
    "cloudTrailDetails": {
      "trailArn": "arn:aws:cloudtrail:us-east-1:${account}:trail/management-trail",
      "startTime": "${start}",
      "endTime": "${end}"
    }
  }'`,
  `    "principalArn": "arn:aws:iam::${account}:role/${role}"
  }' \\
  --cloud-trail-details '{
    "accessRole": "arn:aws:iam::${account}:role/AccessAnalyzerCloudTrailRole",
    "trails": [{
      "cloudTrailArn": "arn:aws:cloudtrail:us-east-1:${account}:trail/management-trail",
      "allRegions": true
    }],
    "startTime": "${start}",
    "endTime": "${end}"
  }'`]];

export const SAMPLE_FIXES = {
  "building-ioc-defanging-and-sharing-pipeline": add("import requests\nimport json\n\nclass IOCDistributor:", "import os"),
  "building-threat-feed-aggregation-with-misp": add("import requests\nfrom datetime import datetime, timedelta\n\nclass MISPSIEMExporter:", "import os"),
  "building-threat-intelligence-feed-integration": add("import requests\n\nsplunk_url =", "import os"),
  "building-vulnerability-scanning-workflow": [IMPORTS,
    ["import requests\n\nnessus_url =", "import os\nimport requests\n\nnessus_url ="],
    ["import requests\nimport csv\n\n# Export Nessus results", "import os\nimport requests\nimport csv\n\n# Export Nessus results"]],
  "implementing-rapid7-insightvm-for-scanning": add("import requests\nimport json\n\nclass InsightVMClient:", "import os"),
  "implementing-taxii-server-with-opentaxii": add("import requests\n\ndef push_to_splunk(", "import os"),
  "implementing-browser-isolation-for-zero-trust": [IMPORTS, ["# Create an isolation session\nsession =", "import json\n\n# Create an isolation session\nsession ="]],
  "implementing-cloud-vulnerability-posture-management": [IMPORTS, ["import subprocess\nfrom datetime import datetime, timezone\n\ndef run_prowler_scan", "import subprocess\nfrom datetime import datetime, timezone\nfrom pathlib import Path\n\ndef run_prowler_scan"]],
  "performing-oauth-scope-minimization-review": [IMPORTS, ["identify stale OAuth grants.\n\"\"\"\n", "identify stale OAuth grants.\n\"\"\"\nfrom datetime import datetime, timedelta\n"]],
  "performing-threat-landscape-assessment-for-sector": add("def generate_sector_report(assessment):", "import datetime\n"),
  "performing-static-malware-analysis-with-pe-studio": ["added a helper function that a Python sample needs to run",
    ["# Extract resources from PE file\nif hasattr(pe,", r`import math
from collections import Counter

def calculate_entropy(data):
    """Shannon entropy in bits per byte (near 8 suggests packed or encrypted data)."""
    if not data:
        return 0.0
    return -sum(n / len(data) * math.log2(n / len(data)) for n in Counter(data).values())

# Extract resources from PE file
if hasattr(pe,`]],
  "implementing-cloud-workload-protection": ["corrected a check that could never find outbound connections",
    [`InstanceIds=instances,
    DocumentName="AWS-RunShellScript",
    Parameters={"commands": ["ss -tlnp | grep ESTABLISHED"]},`, `InstanceIds=["i-1234567890abcdef0"],
    DocumentName="AWS-RunShellScript",
    Parameters={"commands": ["ss -tnp state established"]},`]],
  "detecting-container-drift-at-runtime": ["added the selector that Kubernetes requires",
    [`  name: immutable-app
spec:
  template:
    spec:`, `  name: immutable-app
spec:
  selector:
    matchLabels:
      app: immutable-app
  template:
    metadata:
      labels:
        app: immutable-app
    spec:`]],
  "securing-aws-iam-permissions": policy("123456789012", "AppRole", "2025-01-01T00:00:00Z", "2025-03-01T00:00:00Z"),
  "securing-aws-lambda-execution-roles": [...policy("ACCOUNT", "lambda-execution-role", "2026-01-23T00:00:00Z", "2026-02-23T00:00:00Z"),
    [r`  --name "lambda-role-guardrails" \
`, r`  --name "lambda-role-guardrails" \
  --description "Deny risky Lambda role changes" \
`]],
  "remediating-s3-bucket-misconfiguration": [AWS, [r`  --name PreventS3PublicAccess \
`, r`  --name PreventS3PublicAccess \
  --description "Stop accounts removing S3 Block Public Access" \
`]],
  "implementing-cloud-waf-rules": [AWS, [r`# Example: Exclude SizeRestrictions_BODY for file upload endpoint
aws wafv2 update-web-acl \
  --name production-waf \
  --scope REGIONAL \
  --id <web-acl-id> \
  --lock-token <lock-token> \
`, r`# Example: Exclude SizeRestrictions_BODY for file upload endpoint
# WARNING: update-web-acl replaces the whole rule list. Get the current rules first with
# "aws wafv2 get-web-acl" and include every rule you want to keep, or they are deleted
aws wafv2 update-web-acl \
  --name production-waf \
  --scope REGIONAL \
  --id <web-acl-id> \
  --lock-token <lock-token> \
  --default-action '{"Allow": {}}' \
  --visibility-config SampledRequestsEnabled=true,CloudWatchMetricsEnabled=true,MetricName=production-waf \
`],
    [r`# Rate limiting rule for login endpoint (100 requests per 5 minutes per IP)
aws wafv2 update-web-acl \
`, r`# Rate limiting rule for login endpoint (100 requests per 5 minutes per IP)
# WARNING: this replaces the whole rule list, so also include every rule you want to keep
aws wafv2 update-web-acl \
  --visibility-config SampledRequestsEnabled=true,CloudWatchMetricsEnabled=true,MetricName=production-waf \
`],
    ["# Enable WAF logging to S3\n", "# Enable WAF logging to S3 (the bucket name must start with aws-waf-logs-)\n"],
    ["arn:aws:s3:::waf-logs-bucket", "arn:aws:s3:::aws-waf-logs-example"],
    ["AND timestamp > date_add('day', -7, now())", "AND from_unixtime(timestamp / 1000) > date_add('day', -7, now())"],
  ],
  "detecting-aws-guardduty-findings-automation": [AWS, [r`# Enable additional data sources
aws guardduty update-detector \
  --detector-id DETECTOR_ID \
  --data-sources '{
    "S3Logs": {"Enable": true},
    "Kubernetes": {"AuditLogs": {"Enable": true}},
    "MalwareProtection": {"ScanEc2InstanceWithFindings": {"EbsVolumes": true}},
    "RuntimeMonitoring": {"Enable": true}
  }'`, r`# Enable additional protection features
aws guardduty update-detector \
  --detector-id DETECTOR_ID \
  --features '[
    {"Name": "S3_DATA_EVENTS", "Status": "ENABLED"},
    {"Name": "EKS_AUDIT_LOGS", "Status": "ENABLED"},
    {"Name": "EBS_MALWARE_PROTECTION", "Status": "ENABLED"},
    {"Name": "RUNTIME_MONITORING", "Status": "ENABLED"}
  ]'`]],
  "implementing-aws-security-hub": [AWS, [r`  "Types": ["Software and Configuration Checks/Vulnerabilities/CVE"],
  "Title": "Unpatched OpenSSL`, r`  "Types": ["Software and Configuration Checks/Vulnerabilities/CVE"],
  "CreatedAt": "2026-01-15T00:00:00Z",
  "UpdatedAt": "2026-01-15T00:00:00Z",
  "Title": "Unpatched OpenSSL`]],
  "detecting-attacks-on-scada-systems": [IMPORTS, ["import json\nimport sys\nfrom collections import defaultdict\nfrom datetime import datetime\nfrom statistics import mean, stdev\n", "import json\nimport os\nimport sys\nfrom collections import defaultdict\nfrom datetime import datetime\nfrom statistics import mean, stdev\n"]],
  "building-cloud-siem-with-sentinel": ["added Azure options that are required",
    ["az sentinel onboarding-state create \\\n", "az sentinel onboarding-state create \\\n  --name default \\\n"]],
  "implementing-ransomware-backup-strategy": ["added Azure options that are required",
    [r`# Lock the policy (irreversible)
az storage container immutability-policy lock \
  --account-name backupaccount \
  --container-name immutable-backups`, r`# Lock the policy (irreversible)
ETAG=$(az storage container immutability-policy show \
  --account-name backupaccount \
  --container-name immutable-backups --query etag --output tsv)
az storage container immutability-policy lock \
  --account-name backupaccount \
  --container-name immutable-backups \
  --if-match "$ETAG"`]],
};

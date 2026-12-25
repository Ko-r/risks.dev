// Corrections from checking Google Cloud, Docker and other tool commands against
// each tool's own published options (December 19, 2026). Merged by audit-fixes.mjs,
// which describes the format.
const r = String.raw;
const GCLOUD = "replaced Google Cloud commands and options that don't exist with the current ones";
const TOOL = "corrected tool options that don't exist in current versions";
const BRANDS = "# Google shut down the API behind gcloud iap oauth-brands and oauth-clients in March 2026,\n# so create the OAuth consent screen and client in the console instead: Google Auth Platform > Clients\n";
const TRUST = "Docker is retiring Content Trust, and current Docker versions no longer include the `docker trust` command. For new work, sign images with [Cosign](https://docs.sigstore.dev/cosign/signing/overview/) instead.";

export const TOOL_FIXES = {
  "implementing-cloud-dlp-for-data-protection": [GCLOUD,
    [r`gcloud dlp inspect-content \
  --content-type=TEXT_PLAIN \
  --min-likelihood=LIKELY \
  --info-types=PHONE_NUMBER,EMAIL_ADDRESS,CREDIT_CARD_NUMBER,US_SOCIAL_SECURITY_NUMBER \
  --storage-type=CLOUD_STORAGE \
  --gcs-uri="gs://sensitive-data-bucket/data/*.csv"
`, r`# (gcloud has no command to create inspection jobs, so this calls the API)
cat > dlp-bucket-job.json << 'EOF'
{
  "inspectJob": {
    "storageConfig": {
      "cloudStorageOptions": {"fileSet": {"url": "gs://sensitive-data-bucket/data/*.csv"}}
    },
    "inspectConfig": {
      "infoTypes": [
        {"name": "PHONE_NUMBER"},
        {"name": "EMAIL_ADDRESS"},
        {"name": "CREDIT_CARD_NUMBER"},
        {"name": "US_SOCIAL_SECURITY_NUMBER"}
      ],
      "minLikelihood": "LIKELY"
    }
  }
}
EOF

curl -X POST "https://dlp.googleapis.com/v2/projects/PROJECT_ID/locations/global/dlpJobs" \
  -H "Authorization: Bearer $(gcloud auth print-access-token)" \
  -H "x-goog-user-project: PROJECT_ID" \
  -H "Content-Type: application/json" \
  -d @dlp-bucket-job.json
`],
    ["gcloud dlp jobs create --project=PROJECT_ID --body-from-file=dlp-job.json", r`curl -X POST "https://dlp.googleapis.com/v2/projects/PROJECT_ID/locations/global/dlpJobs" \
  -H "Authorization: Bearer $(gcloud auth print-access-token)" \
  -H "x-goog-user-project: PROJECT_ID" \
  -H "Content-Type: application/json" \
  -d @dlp-job.json`],
    ["gcloud dlp jobs list", "gcloud alpha dlp jobs list"],
  ],
  "implementing-beyondcorp-zero-trust-access-model": [GCLOUD,
    [r`# Create OAuth consent screen
gcloud iap oauth-brands create \
  --application_title="Corporate Applications" \
  --support_email=security@company.com

# Create OAuth client for IAP
gcloud iap oauth-clients create BRAND_NAME \
  --display_name="BeyondCorp IAP Client"
`, BRANDS],
    ["expression=accessPolicies/POLICY_ID/accessLevels/corporate-managed,title", "expression='accessPolicies/POLICY_ID/accessLevels/corporate_managed' in request.auth.access_levels,title"],
    ["expression=accessPolicies/POLICY_ID/accessLevels/high-trust,title", "expression='accessPolicies/POLICY_ID/accessLevels/high_trust' in request.auth.access_levels,title"],
    ["levels create corporate-managed", "levels create corporate_managed"],
    ["levels create high-trust", "levels create high_trust"],
    [r`gcloud iap settings set --project=PROJECT_ID \
  --resource-type=compute \
  --service=internal-app-backend \
  --reauth-method=LOGIN \
  --max-session-duration=3600s`, r`cat > iap-settings.yaml << 'EOF'
accessSettings:
  reauthSettings:
    method: LOGIN
    maxAge: 3600s
    policyType: MINIMUM
EOF

gcloud iap settings set iap-settings.yaml --project=PROJECT_ID \
  --resource-type=backend-services \
  --service=internal-app-backend`],
    [r`# Verify device inventory in Admin SDK
gcloud endpoint-verification list-endpoints \
  --filter="deviceType=CHROME_BROWSER" \
  --format="table(deviceId, osVersion, isCompliant, encryptionStatus)"

# Create device trust connector for third-party EDR signals
gcloud beyondcorp app connections create crowdstrike-connector \
  --project=PROJECT_ID \
  --location=global \
  --application-endpoint=host=crowdstrike-api.internal:443,port=443 \
  --type=TCP_PROXY_TUNNEL \
  --connectors=projects/PROJECT_ID/locations/us-central1/connectors/connector-1

# List enrolled devices and their compliance status
gcloud alpha devices list --format="table(name,deviceType,complianceState)"`,
    `# gcloud has no device inventory command. See enrolled devices and their status in the
# Google Admin Console under Devices, or through the Cloud Identity Devices API (devices.list).
# Third-party EDR signals (for example CrowdStrike) are also connected in the Admin Console.`],
    [r`# Create a BeyondCorp Enterprise connector for on-prem apps
gcloud beyondcorp app connectors create onprem-connector \
  --project=PROJECT_ID \
  --location=us-central1 \
  --display-name="On-Premises App Connector"

gcloud beyondcorp app connections create hr-portal \
  --project=PROJECT_ID \
  --location=us-central1 \
  --application-endpoint=host=hr.internal.company.com,port=443 \
  --type=TCP_PROXY_TUNNEL \
  --connectors=projects/PROJECT_ID/locations/us-central1/connectors/onprem-connector
`, `# On-prem apps: gcloud no longer includes the BeyondCorp app connector commands.
# It now offers security gateways for private apps. See the current options with:
gcloud beyondcorp security-gateways --help
`],
    [r`gcloud logging sinks create iap-access-audit \
  --destination=bigquery.googleapis.com`, r`gcloud logging sinks create iap-access-audit \
  bigquery.googleapis.com`],
    [r`gcloud alpha monitoring policies create \
  --display-name="BeyondCorp Repeated Access Denials" \
  --condition-display-name="High denial rate" \
  --condition-filter='resource.type="iap_tunnel" AND jsonPayload.decision="DENY"' \
  --condition-threshold-value=10 \
  --condition-threshold-duration=300s \
`, r`# (alerts watch metrics, not log text, so count matching log entries in a metric first;
# try the log filter in Logs Explorer and adjust it until it finds your denials)
gcloud logging metrics create beyondcorp-denials \
  --description="Count of denied IAP requests" \
  --log-filter='resource.type="iap_tunnel" AND jsonPayload.decision="DENY"'

gcloud alpha monitoring policies create \
  --display-name="BeyondCorp Repeated Access Denials" \
  --combiner=OR \
  --condition-display-name="High denial rate" \
  --condition-filter='metric.type="logging.googleapis.com/user/beyondcorp-denials" AND resource.type="iap_tunnel"' \
  --aggregation='{"alignmentPeriod": "300s", "perSeriesAligner": "ALIGN_DELTA"}' \
  --if="> 10" \
  --duration=0s \
`],
  ],
  "configuring-identity-aware-proxy-with-google-iap": [GCLOUD,
    [r`# Create OAuth consent screen
gcloud iap oauth-brands create \
  --application_title="Internal Applications" \
  --support_email=security@company.com

# Create OAuth client
gcloud iap oauth-clients create \
  projects/PROJECT_ID/brands/BRAND_ID \
  --display_name="IAP Web Client"
`, BRANDS],
    [`expression=request.auth.access_levels.exists(x, x == "accessPolicies/POLICY_ID/accessLevels/corporate-device"),`, `expression="accessPolicies/POLICY_ID/accessLevels/managed_device" in request.auth.access_levels,`],
    ["levels create managed-device", "levels create managed_device"],
    ["levels create corp-network", "levels create corp_network"],
    ["levels create high-trust", "levels create high_trust"],
    [`origin.ip in ["203.0.113.0/24"]`, `inIpRange(origin.ip, ["203.0.113.0/24"])`],
    [r`gcloud iap settings set \
  --project=PROJECT_ID \
  --resource-type=compute \
  --service=finance-app \
  reauthSettings.method=LOGIN \
  reauthSettings.maxAge=14400s \
  reauthSettings.policyType=MINIMUM
`, r`cat > finance-reauth.yaml << 'EOF'
accessSettings:
  reauthSettings:
    method: LOGIN
    maxAge: 14400s
    policyType: MINIMUM
EOF

gcloud iap settings set finance-reauth.yaml \
  --project=PROJECT_ID \
  --resource-type=backend-services \
  --service=finance-app
`],
    [r`gcloud iap settings set \
  --project=PROJECT_ID \
  --resource-type=app-engine \
  reauthSettings.method=SECURE_KEY \
  reauthSettings.maxAge=3600s \
  reauthSettings.policyType=MINIMUM
`, r`cat > appengine-reauth.yaml << 'EOF'
accessSettings:
  reauthSettings:
    method: SECURE_KEY
    maxAge: 3600s
    policyType: MINIMUM
EOF

gcloud iap settings set appengine-reauth.yaml \
  --project=PROJECT_ID \
  --resource-type=app-engine
`],
    [r`gcloud iap settings get \
  --project=PROJECT_ID \
  --resource-type=compute \
`, r`gcloud iap settings get \
  --project=PROJECT_ID \
  --resource-type=backend-services \
`],
    [r`  --condition-display-name="Denied access > 50 in 5 min" \
  --condition-filter='metric.type="logging.googleapis.com/user/iap-denied-access"' \
  --condition-threshold-value=50 \
  --condition-threshold-duration=300s \
`, r`  --combiner=OR \
  --condition-display-name="Denied access > 50 in 5 min" \
  --condition-filter='metric.type="logging.googleapis.com/user/iap-denied-access" AND resource.type="gce_backend_service"' \
  --aggregation='{"alignmentPeriod": "300s", "perSeriesAligner": "ALIGN_DELTA"}' \
  --if="> 50" \
  --duration=0s \
`],
  ],
  "implementing-api-threat-protection-with-apigee": [GCLOUD,
    [r`gcloud apigee organizations update $ORG_NAME \
  --advanced-api-security-config=enabled

# View detected abuse alerts
gcloud apigee apis security-reports list \
  --organization=$ORG_NAME \
  --environment=$ENV_NAME

# Create security action to block suspicious traffic
gcloud apigee security-actions create \
  --organization=$ORG_NAME \
  --environment=$ENV_NAME \
  --action-type=DENY \
  --condition-type=IP_ADDRESS \
  --condition-values="192.168.1.100,10.0.0.50" \
  --description="Block identified malicious IPs"`, r`# (gcloud has no commands for this, so these call the Apigee API)
# First look at addonsConfig in this reply. Add any add-ons already enabled to the request below so they stay on
TOKEN=$(gcloud auth print-access-token)
APIGEE="https://apigee.googleapis.com/v1/organizations/$ORG_NAME"
curl -H "Authorization: Bearer $TOKEN" "$APIGEE"

curl -X POST "$APIGEE":setAddons \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"addonsConfig": {"apiSecurityConfig": {"enabled": true}}}'

# View security reports
curl -H "Authorization: Bearer $TOKEN" "$APIGEE/environments/$ENV_NAME/securityReports"

# Create security action to block suspicious traffic
curl -X POST "$APIGEE/environments/$ENV_NAME/securityActions?securityActionId=block-malicious-ips" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{
    "description": "Block identified malicious IPs",
    "state": "ENABLED",
    "conditionConfig": {"ipAddressRanges": ["192.168.1.100", "10.0.0.50"]},
    "deny": {"responseCode": 403}
  }'`],
    [r`gcloud apigee apis deploy \
  --api=$API_NAME \
  --environment=$ENV_NAME \
  --revision=$REVISION \
`, r`gcloud apigee apis deploy $REVISION \
  --api=$API_NAME \
  --environment=$ENV_NAME \
`],
    ["gcloud apigee apis list-deployments", "gcloud apigee deployments list"],
  ],
  "performing-gcp-security-assessment-with-forseti": [GCLOUD,
    [r`  --output-bigquery-dataset=projects/PROJECT_ID/datasets/asset_inventory \
  --output-bigquery-table=resources \
`, r`  --bigquery-table=projects/PROJECT_ID/datasets/asset_inventory/tables/resources \
`],
  ],
  "implementing-gcp-binary-authorization": [GCLOUD,
    ["  --algorithm ec-sign-p256-sha256", "  --default-algorithm ec-sign-p256-sha256"],
    ["gcloud container binauthz attestations sign-and-create", "gcloud beta container binauthz attestations sign-and-create", true],
    [r`# Enable CV on a GKE cluster
gcloud container clusters update CLUSTER_NAME \
  --enable-binauthz-monitoring \
`, r`# Enable CV on a GKE cluster. This keeps the enforcement you set up above and adds
# monitoring with a check-based platform policy (POLICY_ID), which you create first
gcloud beta container clusters update CLUSTER_NAME \
  --binauthz-evaluation-mode=POLICY_BINDINGS_AND_PROJECT_SINGLETON_POLICY_ENFORCE \
  --binauthz-policy-bindings=name=projects/PROJECT_NUMBER/platforms/gke/policies/POLICY_ID \
`],
  ],
  "implementing-zero-trust-in-cloud": ["replaced cloud commands and options that don't exist or would be rejected",
    [r`  --user-trust-provider-type oidc \
`, r`  --user-trust-provider-type oidc \
  --policy-reference-name idp \
`],
    [r`gcloud access-context-manager levels create corporate-device \
  --title="Corporate Device with MFA" \
  --basic-level-spec='{
    "conditions": [
      {
        "devicePolicy": {
          "requireScreenlock": true,
          "allowedEncryptionStatuses": ["ENCRYPTED"],
          "osConstraints": [
            {"osType": "DESKTOP_CHROME_OS", "minimumVersion": "100.0"},
            {"osType": "DESKTOP_MAC", "minimumVersion": "12.0"},
            {"osType": "DESKTOP_WINDOWS", "minimumVersion": "10.0.19041"}
          ]
        },
        "requiredAccessLevels": ["accessPolicies/POLICY_ID/accessLevels/require-mfa"]
      }
    ]
  }'`, r`cat > corporate-device.yaml << 'EOF'
- devicePolicy:
    requireScreenlock: true
    allowedEncryptionStatuses:
      - ENCRYPTED
    osConstraints:
      - osType: DESKTOP_CHROME_OS
        minimumVersion: "100.0.0"
      - osType: DESKTOP_MAC
        minimumVersion: "12.0.0"
      - osType: DESKTOP_WINDOWS
        minimumVersion: "10.0.19041"
  requiredAccessLevels:
    - accessPolicies/POLICY_ID/accessLevels/require_mfa
EOF

gcloud access-context-manager levels create corporate_device \
  --policy=POLICY_ID \
  --title="Corporate Device with MFA" \
  --basic-level-spec=corporate-device.yaml`],
    [r`gcloud access-context-manager levels create managed-device \
  --title="Managed and Encrypted Device" \
  --basic-level-spec='{
    "conditions": [{
      "devicePolicy": {
        "requireScreenlock": true,
        "requireAdminApproval": true,
        "allowedEncryptionStatuses": ["ENCRYPTED"],
        "allowedDeviceManagementLevels": ["COMPLETE"]
      }
    }]
  }'`, r`cat > managed-device.yaml << 'EOF'
- devicePolicy:
    requireScreenlock: true
    requireAdminApproval: true
    allowedEncryptionStatuses:
      - ENCRYPTED
    allowedDeviceManagementLevels:
      - COMPLETE
EOF

gcloud access-context-manager levels create managed_device \
  --policy=POLICY_ID \
  --title="Managed and Encrypted Device" \
  --basic-level-spec=managed-device.yaml`],
    [r`gcloud iap web set-iam-policy \
  --resource-type=backend-services \
  --service=web-app-backend \
  --condition='expression=accessPolicies/POLICY_ID/accessLevels/managed-device'`, r`gcloud iap web add-iam-policy-binding \
  --resource-type=backend-services \
  --service=web-app-backend \
  --member="group:engineering@company.com" \
  --role="roles/iap.httpsResourceAccessor" \
  --condition='expression="accessPolicies/POLICY_ID/accessLevels/managed_device" in request.auth.access_levels,title=ManagedDevice'`],
  ],
  "implementing-zero-trust-network-access": ["replaced cloud commands that don't exist or would be rejected",
    [r`# Configure OAuth consent screen
gcloud iap oauth-brands create \
  --application_title="Corporate Apps" \
  --support_email=security@company.com
`, BRANDS],
    ["levels create corporate-device", "levels create corporate_device"],
    [r`  --user-trust-provider-type oidc \
`, r`  --user-trust-provider-type oidc \
  --policy-reference-name idp \
`],
    [r`  --policy-document '{
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Allow",
      "Principal": "*",
      "Action": "verified-access:AllowAccess",
      "Condition": {
        "StringEquals": {
          "verified-access:user/groups": "engineering"
        }
      }
    }]
  }'`, r`  --policy-document 'permit(principal, action, resource)
    when { context.idp.groups.contains("engineering") };'`],
  ],
  "implementing-gcp-organization-policy-constraints": [GCLOUD,
    [r`gcloud org-policies set-policy \
  --organization=ORGANIZATION_ID \
  location-policy.yaml`, r`gcloud resource-manager org-policies set-policy \
  --organization=ORGANIZATION_ID \
  location-policy.yaml`],
    [r`gcloud org-policies set-policy \
  --organization=ORGANIZATION_ID \
  dry-run-policy.yaml`, r`gcloud org-policies set-policy dry-run-policy.yaml \
  --update-mask=dryRunSpec`],
    [r`constraint: constraints/compute.vmExternalIpAccess
listPolicy:
  allValues: DENY
dryRunSpec: true`, r`name: organizations/ORGANIZATION_ID/policies/compute.vmExternalIpAccess
dryRunSpec:
  rules:
    - denyAll: true`],
    [r`# Check violations against dry-run policy
gcloud org-policies list-custom-constraints \
  --organization=ORGANIZATION_ID`, r`# Confirm the dry-run policy is in place. Actions it would have blocked show up in Cloud Audit Logs
gcloud org-policies describe compute.vmExternalIpAccess \
  --organization=ORGANIZATION_ID`],
  ],
  "implementing-cloud-security-posture-management": [GCLOUD,
    [r`# GCP: Enable Security Command Center Premium
gcloud services enable securitycenter.googleapis.com
gcloud scc settings update --organization=ORG_ID \
  --enable-asset-discovery`, r`# GCP: Turn on the Security Command Center APIs, then its Security Health Analytics scanner
# (choose the Premium tier itself in the Google Cloud console)
gcloud services enable securitycenter.googleapis.com securitycentermanagement.googleapis.com
gcloud scc manage services update sha \
  --organization=ORG_ID --enablement-state=ENABLED`],
  ],
  "hardening-docker-containers-for-production": ["marked Docker Content Trust as being retired",
    ["### Step 4: Enable Docker Content Trust\n", `### Step 4: Enable Docker Content Trust\n\n${TRUST}\n`],
  ],
  "hardening-docker-daemon-configuration": ["marked Docker Content Trust as being retired",
    ["## Content Trust (Image Signing)\n", `## Content Trust (Image Signing)\n\n${TRUST}\n`],
  ],
  "conducting-internal-network-penetration-test": [TOOL, ["--gpp-passwords", "-M gpp_password"]],
  "performing-active-directory-penetration-test": [TOOL, ["--gpp-passwords", "-M gpp_password"]],
  "moving-laterally-with-netexec": [TOOL, ["--loggedon-users --sessions", "--loggedon-users --smb-sessions"]],
  "conducting-cloud-penetration-testing": [TOOL,
    ["set_keys --key-alias test-creds", "# (asks for a key alias such as test-creds, then the keys)\nset_keys"],
    ["scout suite aws", "scout aws"],
  ],
  "performing-aws-privilege-escalation-assessment": [TOOL,
    ["Pacu (new:session) > set_keys --key-alias privesc-test", "Pacu (new:session) > set_keys\n# Enter key alias: privesc-test, then the keys"]],
  "performing-cloud-penetration-testing-with-pacu": [TOOL,
    ["Pacu > set_keys --key-alias pentest-target\n", "Pacu > set_keys\n# Enter key alias: pentest-target\n"]],
  "hunting-for-dns-tunneling-with-zeek": ["updated the RITA commands to version 5",
    [r`rita import /path/to/zeek/logs dataset_name
rita show-dns-fqdn-ips-long dataset_name
rita show-exploded-dns dataset_name
rita show-dns-tunneling dataset_name --csv > dns_tunnel_results.csv`, r`# RITA 5 (version 4 used separate show-* commands)
rita import --database dataset_name --logs /path/to/zeek/logs
# Browse the results
rita view dataset_name
# Or save them as comma-separated text
rita view --stdout dataset_name > rita_results.csv`]],
  "scanning-container-images-with-grype": [TOOL,
    ["grype nginx:latest --explain --id CVE-2024-1234", "grype nginx:latest -o json | grype explain --id CVE-2024-1234"]],
  "performing-kubernetes-penetration-testing": [TOOL, ["kube-hunter --internal", "kube-hunter --interface"]],
  "exploiting-smb-vulnerabilities-with-metasploit": [TOOL,
    ["crackmapexec smb 10.10.0.0/24 --smb-signing", "# Each result line shows signing:True or signing:False\ncrackmapexec smb 10.10.0.0/24"]],
  "migrating-to-post-quantum-cryptography": [TOOL,
    ["cbomkit-theia dir ./myapp --output cbom.json", "cbomkit-theia dir ./myapp > cbom.json"]],
  "implementing-ebpf-security-monitoring": [TOOL,
    [`--process-filter "event_set:PROCESS_KPROBE"`, "--event-types PROCESS_KPROBE"]],
  "building-incident-timeline-with-timesketch": [TOOL,
    ["timesketch_importer --sigma-rules /path/to/sigma/rules/", "# (run on the Timesketch server itself, for example inside its container)\ntsctl import-sigma-rules /path/to/sigma/rules/"]],
  "performing-static-malware-analysis-with-pe-studio": [TOOL,
    ["floss suspect.exe --output-json floss_output.json", "floss --json suspect.exe > floss_output.json"]],
  "auditing-cloud-with-cis-benchmarks": [TOOL,
    ["scout suite aws", "scout aws"],
    ["  --ruleset cis-5.0 \\", "  --ruleset cis-1.2.0.json \\"],
    ["# Multi-account AWS scan using ScoutSuite", "# AWS scan using ScoutSuite (its newest CIS ruleset for AWS is 1.2.0, so use Prowler above for CIS 5.0)"],
  ],
  "detecting-typosquatting-packages": ["corrected the typomania example",
    ["cargo run --example registry -- --corpus top-pypi-packages.json --name reqeusts", "cargo run --example registry -- --top-packages requests,urllib3,numpy reqeusts"],
    ["feed your popular corpus, then check a name.", "list your popular packages, then the name to check."]],
  "securing-container-registry-images": ["replaced the SBOM command that Cosign has removed",
    [r`# Attach SBOM to the image as an OCI artifact
cosign attach sbom --sbom sbom-spdx.json \
`, r`# Attach the SBOM to the image as a signed attestation (Step 4 covers signing keys)
cosign attest --type spdxjson --predicate sbom-spdx.json --key cosign.key \
`],
    [r`cosign attach sbom --sbom sbom.json \
`, r`cosign attest --type spdxjson --predicate sbom.json --key env://COSIGN_PRIVATE_KEY \
`]],
  "auditing-terraform-infrastructure-for-security": [TOOL,
    ["# List available policies\nterrascan scan --list-policies -t aws", "# Download the policies, then list the AWS ones\nterrascan init\nls ~/.terrascan/pkg/policies/opa/rego/aws"]],
  "analyzing-memory-dumps-with-volatility": [TOOL,
    [r`--yara-rules "rule FindC2 { strings: \$s1 = \"gate.php\" condition: \$s1 }"`, `--yara-string "gate.php"`],
    [r`--yara-rules "rule AES_Key { strings: \$sbox = { 63 7C 77 7B F2 6B 6F C5 } condition: \$sbox }"`, `--yara-string "{ 63 7C 77 7B F2 6B 6F C5 }"`],
    ["vol3 -f memory.dmp timeliner.Timeliner --output-file timeline.csv", "vol3 -q -r csv -f memory.dmp timeliner.Timeliner > timeline.csv"]],
  "investigating-ransomware-attack-artifacts": [TOOL,
    ["memory.raw yarascan \\", "memory.raw yarascan.YaraScan \\", true],
    ["--yara-rules 'rule AES_Key { strings: $aes = { 63 7C 77 7B F2 6B 6F C5 30 01 67 2B FE D7 AB 76 } condition: $aes }'", "--yara-string '{ 63 7C 77 7B F2 6B 6F C5 30 01 67 2B FE D7 AB 76 }'"],
    [`--yara-rules 'rule RSA_Key { strings: $rsa = "RSA PRIVATE KEY" condition: $rsa }'`, `--yara-string 'RSA PRIVATE KEY'`]],
};

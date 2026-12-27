// Corrections from the December 19, 2026 check of every guide.
// Used by ../fix-guides.mjs, which describes the format.
// A third value of true means: correct every place the text appears.
import { SAMPLE_FIXES } from "./sample.mjs";
import { TOOL_FIXES } from "./tool.mjs";

export const AUDIT_DATE = "December 19, 2026";

const r = String.raw;
const all = (from, to) => [from, to, true];
const link = (from, to) => [from, to, true];
const LINKS = "replaced a reference link that no longer works";
const IDS = "updated MITRE ATT&CK IDs that MITRE has replaced";
const ENTRA = "replaced Microsoft's retired AzureAD and MSOnline commands with Microsoft Graph PowerShell";
const QUOTES = "corrected Windows folder paths whose last backslash broke the command";
const CONNECT = r`# Needs the Microsoft Graph PowerShell modules; the old AzureAD and MSOnline modules are retired
Connect-MgGraph -Scopes "User.ReadWrite.All","Directory.AccessAsUser.All"
`;
const PASSWORD = r`@{ Password = $newPassword; ForceChangePasswordNextSignIn = $true }`;

export const AUDIT = {
  // Account lockout during an incident
  "conducting-cloud-incident-response": [ENTRA,
    [r`# Disable compromised user
Set-AzureADUser -ObjectId "user@tenant.onmicrosoft.com" -AccountEnabled $false`,
    r`${CONNECT}
# Disable compromised user
Update-MgUser -UserId "user@tenant.onmicrosoft.com" -AccountEnabled:$false`],
    [r`Revoke-AzureADUserAllRefreshToken -ObjectId "user-object-id"`, r`Revoke-MgUserSignInSession -UserId "user-object-id"`],
  ],
  "conducting-phishing-incident-response": [ENTRA,
    [r`Connect-AzureAD
Revoke-AzureADUserAllRefreshToken -ObjectId "user@corp.com"
Set-AzureADUserPassword -ObjectId "user@corp.com" -ForceChangePasswordNextLogin $true
`,
    r`${CONNECT}$newPassword = Read-Host "Temporary password"
Update-MgUser -UserId "user@corp.com" -PasswordProfile ${PASSWORD}
Revoke-MgUserSignInSession -UserId "user@corp.com"
`],
  ],
  "containing-active-breach": [ENTRA,
    ["(Azure AD: `Revoke-AzureADUserAllRefreshToken`)", "(Microsoft Entra ID: `Revoke-MgUserSignInSession`)"],
  ],
  "eradicating-malware-from-infected-systems": [ENTRA,
    [r`Get-AzureADUser -All $true | ForEach-Object {
  Revoke-AzureADUserAllRefreshToken -ObjectId $_.ObjectId
}`,
    r`${CONNECT}Get-MgUser -All | ForEach-Object {
  Revoke-MgUserSignInSession -UserId $_.Id
}`],
    ["```bash\n# Reset all compromised user passwords", "```powershell\n# Reset all compromised user passwords"],
  ],
  "investigating-phishing-email-incident": [ENTRA,
    [r`$impactedUsers = @("user1@company.com", "user2@company.com")
foreach ($user in $impactedUsers) {
    Set-MsolUserPassword -UserPrincipalName $user -ForceChangePassword $true
    Revoke-AzureADUserAllRefreshToken -ObjectId (Get-AzureADUser -ObjectId $user).ObjectId
}`,
    r`${CONNECT}$impactedUsers = @("user1@company.com", "user2@company.com")
foreach ($user in $impactedUsers) {
    $newPassword = Read-Host "Temporary password for $user"
    Update-MgUser -UserId $user -PasswordProfile ${PASSWORD}
    Revoke-MgUserSignInSession -UserId $user
}`],
  ],
  "performing-cloud-incident-containment-procedures": [ENTRA,
    [r`# Revoke all user sessions
Revoke-AzureADUserAllRefreshToken -ObjectId "user-object-id"

# Disable user account
Set-AzureADUser -ObjectId "user-object-id" -AccountEnabled $false

# Reset user password
Set-AzureADUserPassword -ObjectId "user-object-id" -Password (
  ConvertTo-SecureString "TempP@ss!" -AsPlainText -Force
) -ForceChangePasswordNextLogin $true
`,
    r`${CONNECT}
# Disable user account
Update-MgUser -UserId "user-object-id" -AccountEnabled:$false

# Reset user password
$newPassword = Read-Host "Temporary password"
Update-MgUser -UserId "user-object-id" -PasswordProfile ${PASSWORD}

# Revoke all user sessions
Revoke-MgUserSignInSession -UserId "user-object-id"
`],
    ["Remove-AzureADServiceAppRoleAssignment -ObjectId \"sp-object-id\" \\\n  -AppRoleAssignmentId \"assignment-id\"",
     "# (also needs the AppRoleAssignment.ReadWrite.All scope)\nRemove-MgServicePrincipalAppRoleAssignment -ServicePrincipalId \"sp-object-id\" `\n  -AppRoleAssignmentId \"assignment-id\""],
  ],

  // Commands and code that could not run
  "analyzing-prefetch-files-for-execution-history": [QUOTES,
    all(r`"C:\cases\prefetch\"`, r`"C:\cases\prefetch"`),
    all(r`"C:\cases\analysis\"`, r`"C:\cases\analysis"`),
  ],
  "analyzing-windows-lnk-files-for-artifacts": [QUOTES,
    all(r`"C:\cases\lnk\recent\"`, r`"C:\cases\lnk\recent"`),
    all(r`"C:\cases\analysis\"`, r`"C:\cases\analysis"`),
  ],
  "analyzing-slack-space-and-file-system-artifacts": [`${QUOTES}, and rewrote the file table script, which called functions that don't exist`,
    all(r`"C:\cases\analysis\"`, r`"C:\cases\analysis"`),
    [r`python3 << 'PYEOF'
from mft import PyMft
import csv

mft = PyMft(open('/cases/case-2024-001/ntfs/MFT', 'rb').read())

deleted_files = []
suspicious_files = []

for entry in mft.entries():
    if entry is None:
        continue

    filename = entry.get_filename()
    if filename is None:
        continue

    is_deleted = not entry.is_active()
    is_directory = entry.is_directory()
    created = entry.get_created_timestamp()
    modified = entry.get_modified_timestamp()
    mft_modified = entry.get_mft_modified_timestamp()
    size = entry.get_file_size()

    # Flag deleted files for recovery
    if is_deleted and not is_directory and size > 0:
        deleted_files.append({
            'filename': filename,
            'size': size,
            'created': str(created),
            'modified': str(modified),
            'entry_number': entry.entry_number
        })

    # Detect timestomping (MFT modified time != $SI modified time)
    si_modified = entry.get_si_modified_timestamp()
    fn_modified = entry.get_fn_modified_timestamp()
    if si_modified and fn_modified:
        if abs((si_modified - fn_modified).total_seconds()) > 86400:  # >1 day difference
            suspicious_files.append({
                'filename': filename,
                'si_modified': str(si_modified),
                'fn_modified': str(fn_modified),
                'delta': str(si_modified - fn_modified)
            })
`,
    r`# Reads the CSV that MFTECmd made above. Copy it here as mftecmd.csv first.
python3 << 'PYEOF'
import csv

deleted_files = []
suspicious_files = []

with open('/cases/case-2024-001/analysis/mftecmd.csv', encoding='utf-8-sig', newline='') as f:
    for row in csv.DictReader(f):
        size = int(row['FileSize'] or 0)

        # Flag deleted files for recovery
        if row['InUse'] == 'False' and row['IsDirectory'] == 'False' and size > 0:
            deleted_files.append({
                'filename': row['FileName'],
                'size': size,
                'modified': row['LastModified0x10'],
                'entry_number': row['EntryNumber']
            })

        # Possible timestomping: $SI created before $FN created.
        # Copied or unpacked files can look like this too, so check each one.
        if row['SI<FN'] == 'True':
            suspicious_files.append({
                'filename': row['FileName'],
                'si_created': row['Created0x10'],
                'fn_created': row['Created0x30']
            })
`],
    ["    print(f\"  {f['filename']}: $SI={f['si_modified']}, $FN={f['fn_modified']} (delta: {f['delta']})\")",
     "    print(f\"  {f['filename']}: $SI={f['si_created']}, $FN={f['fn_created']}\")"],
  ],
  "analyzing-malware-persistence-with-autoruns": ["corrected folder names in the script, which stopped it from running",
    [r`["\temp\\", "\appdata\local\temp", "\users\public\\"]`, r`["\\temp\\", "\\appdata\\local\\temp", "\\users\\public\\"]`],
  ],
  "performing-malware-persistence-investigation": ["corrected the report script, which failed on Python 3.11 and older",
    [r`    report += f"   {entry['location'].split('\\')[-1]}: {entry['value'][:100]}\n"`,
     r`    service = entry['location'].split('\\')[-1]
    report += f"   {service}: {entry['value'][:100]}\n"`],
  ],
  "implementing-semgrep-for-custom-sast-rules": ["corrected a rule file that Semgrep couldn't read, and the name of the Semgrep image",
    [r`- pattern: jwt.decode($TOKEN, ..., options={"verify_signature": False}, ...)`, r`- pattern: 'jwt.decode($TOKEN, ..., options={"verify_signature": False}, ...)'`],
    all("returntocorp/semgrep", "semgrep/semgrep"),
  ],
  "implementing-api-threat-protection-with-apigee": ["moved a comment that made the proxy file invalid",
    [`<!-- apiproxy/proxies/default.xml -->
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
`, `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<!-- apiproxy/proxies/default.xml -->
`],
  ],
  "building-detection-rules-with-sigma": ["corrected the Sigma installs, imports and test command",
    // The Kusto backend has its own install in Step 3. Next to a current sigma-cli, pip picks an old one that breaks the sigma command.
    (text) => text.replace(/# Install (?:pySigma and validators|the sigma command, the validators and the backends used below)\npip install (?:pySigma|sigma-cli) pySigma-validators-sigmaHQ[^\n]*\n/,
      "# Install the sigma command, the validators and the Splunk and Elastic backends\npip install sigma-cli pySigma-validators-sigmaHQ pySigma-backend-splunk pySigma-backend-elasticsearch\n"),
    ["from sigma.validators.core import SigmaValidator\n", "from sigma.plugins import InstalledSigmaPlugins\nfrom sigma.validation import SigmaValidator\n"],
    ["validator = SigmaValidator()\n", "validator = SigmaValidator(InstalledSigmaPlugins.autodiscover().validators.values())\n"],
    ["{issue.severity}: {issue.message}", "{issue.severity.name}: {issue}"],
    ["import ecs_windows_pipeline\n\npipeline = ecs_windows_pipeline()", "import ecs_windows\n\npipeline = ecs_windows()"],
    ["from sigma.backends.microsoft365defender import Microsoft365DefenderBackend\n\nbackend = Microsoft365DefenderBackend()",
     "from sigma.backends.kusto import KustoBackend\nfrom sigma.pipelines.microsoftxdr import microsoft_xdr_pipeline\n\n# Uses the Defender XDR tables, which Sentinel can also hold\nbackend = KustoBackend(processing_pipeline=microsoft_xdr_pipeline())"],
    ["# Use sigma test framework\nsigma test rule.yml --target splunk --pipeline splunk_windows",
     "# Match the rule against saved events (an .evtx file also needs: pip install \"sigma-cli[evtx]\")\nsigma match rule.yml --events sample_events.evtx"],
    ["      - run: pip install pySigma pySigma-validators-sigmaHQ\n", "      - run: pip install sigma-cli pySigma-validators-sigmaHQ pySigma-backend-splunk\n"],
  ],
  "implementing-supply-chain-security-with-in-toto": ["updated the key, signing and verification steps for in-toto 3, which removed the old ones",
    ["from in_toto.models.layout import Layout, Step, Inspection\nfrom securesystemslib.interface import import_ed25519_privatekey_from_file\n", "from in_toto.models.layout import Layout, Step, Inspection\n"],
    [`# Generate Ed25519 key pairs for each functionary
mkdir -p keys

# Project owner key (signs the layout)
in-toto-keygen --type ed25519 keys/owner

# CI builder key
in-toto-keygen --type ed25519 keys/builder

# Security scanner key
in-toto-keygen --type ed25519 keys/scanner
`, `pip install "in-toto==3.1.0"

# Generate Ed25519 key pairs: owner signs the layout, builder is CI, scanner is the security scan.
# These private keys have no password, so keep them in a secret store and out of Git.
mkdir -p keys && chmod 700 keys
for name in owner builder scanner; do
  openssl genpkey -algorithm ed25519 -out "keys/$name"
  openssl pkey -in "keys/$name" -pubout -out "keys/$name.pub"
  chmod 600 "keys/$name"
done
`],
    ["from securesystemslib.signer import CryptoSigner\nfrom securesystemslib.interface import import_ed25519_publickey_from_file\n",
     "from cryptography.hazmat.primitives.serialization import load_pem_private_key\nfrom securesystemslib.signer import CryptoSigner\n"],
    [`    builder_key = import_ed25519_publickey_from_file("keys/builder.pub")
    scanner_key = import_ed25519_publickey_from_file("keys/scanner.pub")

    layout.keys = {
        builder_key["keyid"]: builder_key,
        scanner_key["keyid"]: scanner_key,
    }
`, `    builder_key = layout.add_functionary_key_from_path("keys/builder.pub")
    scanner_key = layout.add_functionary_key_from_path("keys/scanner.pub")
`],
    [`    owner_signer = CryptoSigner.from_priv_key_uri("file:keys/owner")
`, `    with open("keys/owner", "rb") as f:
        owner_signer = CryptoSigner(load_pem_private_key(f.read(), password=None))
`],
    all("  --key keys/", "  --signing-key keys/"),
    ["  --layout-key keys/owner.pub \\\n  --link-dir ./link-metadata/", "  --verification-keys keys/owner.pub \\\n  --link-dir ."],
  ],
  "orchestrating-llm-attacks-with-pyrit": ["fixed the PyRIT version, because later versions removed the orchestrators this guide uses",
    ["- Python 3.11+ (3.12/3.13 supported); a dedicated virtual environment.\n- Install PyRIT from PyPI:", "- Python 3.11, 3.12 or 3.13; a dedicated virtual environment.\n- Install PyRIT 0.9.0 from PyPI. PyRIT 1.x replaced orchestrators with `pyrit.executor.attack`, so this guide's code doesn't run on it:"],
    ["python -m pip install -U pyrit\n", "python -m pip install \"pyrit==0.9.0\"\n"],
  ],
  "implementing-aws-nitro-enclave-security": ["corrected the attestation code: the Python packages, which certificate is the root, and a warning that it doesn't check the signature",
    [`      import nsm_util
      nsm_fd = nsm_util.nsm_lib_init()
      attestation_doc = nsm_util.nsm_get_attestation_doc(
          nsm_fd,
          public_key=public_key_der,
          user_data=None,
          nonce=None
      )
      return attestation_doc
`, `      import aws_nsm_interface  # pip install aws-nsm-interface
      nsm_fd = aws_nsm_interface.open_nsm_device()
      try:
          return aws_nsm_interface.get_attestation_doc(
              nsm_fd, public_key=public_key_der
          )["document"]
      finally:
          aws_nsm_interface.close_nsm_device(nsm_fd)
`],
    ["  import cbor2\n  from cose import CoseMessage\n", "  # WARNING: this sample covers only steps 1, 4, 6 and 7. It does NOT verify the signature,\n  # the certificate chain or the expiry dates (steps 2, 3 and 5), so a forged document\n  # can pass. Add those checks before trusting the result.\n  import cbor2\n  from pycose.messages import CoseMessage  # pip install pycose\n"],
    ["      # Check root CA is AWS Nitro\n      root = cabundle[-1]\n", "      # Check root CA is AWS Nitro (AWS puts the root first in the bundle)\n      root = cabundle[0]\n"],
  ],
  "extracting-memory-artifacts-with-rekall": ["added a warning that Rekall is no longer maintained",
    ["## Instructions\n", "## Instructions\n\n> **Rekall is no longer maintained.** Its repository was archived and last changed in 2020, so it may not install on current Python or read recent Windows images. For new work, use Volatility 3, which has matching plugins such as `windows.pslist`, `windows.psscan`, `windows.malfind`, `windows.netscan` and `windows.dlllist`.\n"],
  ],
  "deploying-osquery-for-endpoint-monitoring": ["replaced apt-key, which current Debian and Ubuntu no longer have, and a dead download link",
    [`export OSQUERY_KEY=1484120AC4E9F8A1A577AEEE97A80C63C9D8B80B
apt-key adv --keyserver hkp://keyserver.ubuntu.com:80 --recv-keys $OSQUERY_KEY
add-apt-repository 'deb [arch=amd64] https://pkg.osquery.io/deb deb main'
apt-get update && apt-get install osquery -y
`, `sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://pkg.osquery.io/deb/pubkey.gpg | sudo tee /etc/apt/keyrings/osquery.asc > /dev/null
# Stop unless this shows 1484120AC4E9F8A1A577AEEE97A80C63C9D8B80B
gpg --show-keys --with-fingerprint /etc/apt/keyrings/osquery.asc
echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/osquery.asc] https://pkg.osquery.io/deb deb main" | sudo tee /etc/apt/sources.list.d/osquery.list
sudo apt-get update && sudo apt-get install -y osquery
`],
    all("https://osquery.io/downloads/official", "https://github.com/osquery/osquery/releases"),
    all("https://osquery.io/downloads", "https://github.com/osquery/osquery/releases"),
  ],
  "implementing-zero-trust-with-hashicorp-boundary": ["replaced apt-key, which current Debian and Ubuntu no longer have",
    [`curl -fsSL https://apt.releases.hashicorp.com/gpg | sudo apt-key add -
sudo apt-add-repository "deb [arch=amd64] https://apt.releases.hashicorp.com $(lsb_release -cs) main"
`, `curl -fsSL https://apt.releases.hashicorp.com/gpg | sudo gpg --dearmor -o /usr/share/keyrings/hashicorp-archive-keyring.gpg
echo "deb [arch=amd64 signed-by=/usr/share/keyrings/hashicorp-archive-keyring.gpg] https://apt.releases.hashicorp.com $(lsb_release -cs) main" | sudo tee /etc/apt/sources.list.d/hashicorp.list
`],
  ],
  "configuring-zscaler-private-access-for-ztna": ["removed an Ubuntu install whose download no longer answers",
    [`curl -sS https://dist.private.zscaler.com/apt/pubkey.gpg | sudo apt-key add -
echo "deb https://dist.private.zscaler.com/apt stable main" | sudo tee /etc/apt/sources.list.d/zpa.list
sudo apt update && sudo apt install -y zpa-connector
`, `# The repository this guide used no longer answers. Follow the install steps shown
# in your ZPA Admin Portal for the systems Zscaler supports now.
`],
  ],
  "securing-serverless-functions": ["replaced the retired Semgrep action, and a vulnerability number that was withdrawn",
    ["        uses: returntocorp/semgrep-action@v1\n        with:\n          config: p/owasp-top-ten\n", "        run: docker run --rm -v \"$PWD:/src\" semgrep/semgrep semgrep scan --config p/owasp-top-ten --error /src\n"],
    ["CVE-2022-23529 (CRITICAL)", "CVE-2022-23540 (MEDIUM)"],
  ],
  "implementing-api-schema-validation-security": ["removed a pipeline step that ran a script nobody published",
    [`      - name: Check for Security Anti-Patterns
        run: |
          python3 scripts/schema_security_check.py openapi.yaml

`, ""],
  ],
  "performing-web-application-vulnerability-triage": ["marked a script that was never published",
    ["# Process DAST/SAST results through triage pipeline\n", "# Example only: the original library never published this script. Write your own from the\n# scoring code above, or record the results by hand.\n# Process DAST/SAST results through triage pipeline\n"],
  ],
  "building-ioc-enrichment-pipeline-with-opencti": ["closed an unfinished code block",
    [`if __name__ == "__main__":
    connector = CustomEnrichmentConnector()`, `if __name__ == "__main__":
    connector = CustomEnrichmentConnector()
` + "```"],
  ],

  // Retired ATT&CK IDs
  ...Object.fromEntries([
    "analyzing-email-headers-for-phishing-investigation", "building-phishing-reporting-button-workflow",
    "detecting-business-email-compromise", "detecting-business-email-compromise-with-ai",
    "detecting-spearphishing-with-email-gateway", "implementing-anti-phishing-training-program",
    "implementing-google-workspace-admin-security", "implementing-google-workspace-phishing-protection",
    "implementing-mimecast-targeted-attack-protection", "implementing-proofpoint-email-security-gateway",
    "implementing-soar-playbook-for-phishing", "performing-brand-monitoring-for-impersonation",
  ].map((name) => [name, [IDS, ["  - id: T1672\n", "  - id: T1684.002\n"]]])),
  "analyzing-windows-event-logs-in-splunk": [IDS, ["(T1574.002)", "(T1574.001, formerly T1574.002)"]],
  "building-attack-pattern-library-from-cti-reports": [IDS, [`"dll side-loading": "T1574.002"`, `"dll side-loading": "T1574.001"`]],
  "detecting-dll-sideloading-attacks": [IDS,
    ["| T1574.002 | DLL Side-Loading |\n| T1574.001 | DLL Search Order Hijacking |\n", "| T1574.001 | DLL (covers DLL Side-Loading, formerly T1574.002, and Search Order Hijacking) |\n"],
    ["Technique: T1574.002\n", "Technique: T1574.001\n"],
  ],
  "implementing-siem-use-cases-for-detection": [IDS, ["DLL Side-Loading (T1574.002) ", "DLL Side-Loading (T1574.001) "]],
  "detecting-evasion-techniques-in-endpoint-logs": [IDS,
    ["(T1070.001)", "(T1685.005, formerly T1070.001)"],
    ["Disabling (T1562)", "Disabling (T1685, formerly T1562)"],
  ],
  "detecting-secure-boot-bypass": [IDS, ["| T1562.001 | Impair Defenses: Disable or Modify Tools |", "| T1685 | Disable or Modify Tools (formerly T1562.001) |"]],
  "detecting-suspicious-powershell-execution": [IDS, ["| T1562.001 | Disable or Modify Tools |", "| T1685 | Disable or Modify Tools (formerly T1562.001) |"]],
  "implementing-mitre-attack-coverage-mapping": [IDS, [`"T1070.001", "T1021.001"`, `"T1685.005", "T1021.001"`]],
  "performing-purple-team-atomic-testing": [IDS,
    [`"T1070", "T1070.001", "T1070.004"`, `"T1070", "T1685.005", "T1070.004"`],
    [`"T1562", "T1562.001",`, `"T1685",`],
  ],
  "detecting-dnp3-protocol-anomalies": [IDS,
    ["T0839 - Module Firmware", "T1693.002 - Module Firmware"],
    all("T0855 - Unauthorized Command Message", "T1692.001 - Unauthorized Command Message"),
  ],
  "detecting-modbus-command-injection-attacks": [IDS, all("T0855 - Unauthorized Command Message", "T1692.001 - Unauthorized Command Message")],
  "detecting-modbus-protocol-anomalies": [IDS, all("T0855 - Unauthorized Command Message", "T1692.001 - Unauthorized Command Message")],
  "detecting-stuxnet-style-attacks": [IDS,
    all("T0839 - Module Firmware", "T1693.002 - Module Firmware"),
    ["T0856 - Spoof Reporting Message", "T1692.002 - Spoof Reporting Message"],
  ],

  // Dead links
  "building-vulnerability-dashboard-with-defectdojo": [LINKS, link("https://defectdojo.github.io/django-DefectDojo/integrations/api-v2-docs/", "https://docs.defectdojo.com/en/api/api-v2-docs/")],
  "implementing-aws-iam-permission-boundaries": [LINKS, link("https://docs.aws.amazon.com/prescriptive-guidance/latest/transitioning-to-multiple-aws-accounts/creating-a-permissions-boundary.html", "https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html")],
  "implementing-gcp-organization-policy-constraints": [LINKS, link("https://docs.google.com/resource-manager/docs/organization-policy/org-policy-constraints", "https://docs.cloud.google.com/organization-policy/reference/org-policy-constraints")],
  "performing-ssl-tls-inspection-configuration": [LINKS,
    link("https://docs.paloaltonetworks.com/network-security/decryption)", "https://docs.paloaltonetworks.com/network-security/decryption/administration/decryption-overview)"),
    link("https://www.cisa.gov/news-events/alerts/2017/03/13/https-interception-weakens-tls-security", "https://www.cisa.gov/news-events/alerts/2017/03/16/https-interception-weakens-tls-security")],
  "parsing-artifacts-with-eric-zimmerman-tools": [LINKS, link("https://github.com/EricZimmerman/Shellbags", "https://ericzimmerman.github.io/")],
  "analyzing-apt-group-with-mitre-navigator": [LINKS, link("https://github.com/mitre-attack/attack-navigator/blob/master/layers/LAYERFORMATv4_5.md", "https://github.com/mitre-attack/attack-navigator/blob/main/layers/spec/v4.5/layerformat.md")],
  "performing-linux-log-forensics-investigation": [LINKS, link("https://nostarch.com/linuxforensics", "https://nostarch.com/practical-linux-forensics")],
  "exploiting-zerologon-vulnerability-cve-2020-1472": [LINKS, link("https://support.microsoft.com/en-us/topic/how-to-manage-the-changes-in-netlogon-secure-channel-connections-associated-with-cve-2020-1472-f7e8cc17-0309-1d6a-304e-5ba73f3a1f24", "https://support.microsoft.com/help/4557222")],
  "implementing-runtime-security-with-tetragon": [LINKS, link("https://www.cncf.io/projects/tetragon/", "https://tetragon.io/")],
  "implementing-epss-score-for-vulnerability-prioritization": [LINKS, link("https://www.first.org/epss/api", "https://api.first.org/epss/"), link("https://www.first.org/epss/model", "https://www.first.org/epss/")],
  "exploiting-adcs-with-certipy": [LINKS, link("https://www.thehacker.recipes/ad/movement/ad-cs", "https://www.thehacker.recipes/ad/movement/adcs/")],
  "defending-llms-with-guardrails": [LINKS, link("https://llm-guard.com/", "https://protectai.github.io/llm-guard/")],
  "analyzing-golang-malware-with-ghidra": [LINKS, link("https://go-re.tk/about/", "https://github.com/goretk/redress")],
};
// More links in guides that are also corrected above.
AUDIT["detecting-secure-boot-bypass"].push(
  link("https://github.com/jejb/sbsigntools", "https://git.kernel.org/pub/scm/linux/kernel/git/jejb/sbsigntools.git"),
  link("https://support.microsoft.com/topic/kb5025885", "https://support.microsoft.com/help/5025885"),
);
// Also in the install corrections.
AUDIT["implementing-bgp-security-with-rpki"] = [LINKS, link("https://www.nlnetlabs.nl/projects/rpki/routinator/", "https://routinator.docs.nlnetlabs.nl/")];
// The IDs in this guide's text, next to its IDs in the header.
AUDIT["investigating-phishing-email-incident"][0] += `; ${IDS}`;
AUDIT["investigating-phishing-email-incident"].push(["  - id: T1672\n", "  - id: T1684.002\n"]);
AUDIT["performing-purple-team-exercise"] = [IDS,
  ["| T1070.001 | Clear Logs |", "| T1685.005 | Clear Logs |"],
  ["T1070.001 Event Log Clearing", "T1685.005 Event Log Clearing"],
];

// Guides that use helper files the note should point to.
export const AUDIT_HELPERS = [
  "deploying-active-directory-honeytokens", "detecting-ai-model-prompt-injection-attacks", "detecting-bluetooth-low-energy-attacks",
  "detecting-lateral-movement-with-zeek", "implementing-attack-surface-management", "implementing-browser-isolation-for-zero-trust",
  "implementing-gdpr-data-subject-access-request", "implementing-llm-guardrails-for-security", "performing-cloud-log-forensics-with-athena",
  "performing-privacy-impact-assessment", "validating-backup-integrity-for-recovery",
];

// Cloud commands, checked against the AWS and Azure command lists.
const CLOUD = {
  "implementing-aws-config-rules-for-compliance": [
    "replaced cloud commands that don't exist with the current ones",
    [
      "aws configservice get-aggregate-compliance-summary-by-source \\",
      "aws configservice get-aggregate-config-rule-compliance-summary \\"
    ]
  ],
  "implementing-aws-security-hub-compliance": [
    "replaced cloud commands that don't exist with the current ones",
    [
      "aws securityhub get-standards-control-associations \\",
      "aws securityhub list-standards-control-associations \\"
    ]
  ],
  "implementing-aws-macie-for-data-classification": [
    "replaced cloud commands that don't exist with the current ones",
    [
      "--schedule-frequency-details '{\n    \"weekly\": {",
      "--schedule-frequency '{\n    \"weeklySchedule\": {"
    ]
  ],
  "implementing-cloud-dlp-for-data-protection": [
    "replaced cloud commands that don't exist with the current ones",
    [
      "--schedule-frequency-details '{\"weekly\":",
      "--schedule-frequency '{\"weeklySchedule\":"
    ],
    [
      "aws macie2 create-findings-report \\\n  --finding-criteria",
      "aws macie2 list-findings \\\n  --finding-criteria"
    ],
    [
      "# Azure: Configure DLP policy for Storage accounts\naz security assessment create \\\n  --name \"storage-sensitive-data\" \\\n  --assessed-resource-type \"Microsoft.Storage/storageAccounts\"\n\n",
      ""
    ],
    [
      "--extensions '[{\"name\":\"SensitiveDataDiscovery\",\"isEnabled\":\"True\"}]'",
      "--extensions name=SensitiveDataDiscovery isEnabled=True"
    ]
  ],
  "implementing-cloud-vulnerability-posture-management": [
    "replaced cloud commands that don't exist with the current ones",
    [
      "az security secure-score list",
      "az security secure-scores list"
    ]
  ],
  "implementing-azure-defender-for-cloud": [
    "replaced cloud commands that don't exist with the current ones",
    [
      "az security secure-score list",
      "az security secure-scores list"
    ],
    [
      "# Enable Defender for Containers auto-provisioning components\naz security setting update \\\n  --name Sentinel \\\n  --setting-kind DataExportSettings\n\n",
      ""
    ],
    [
      "# Enable specific compliance standards\naz security regulatory-compliance-standards update \\\n  --name \"CIS-Azure-2.0\" --state \"Enabled\"\n\naz security regulatory-compliance-standards update \\\n  --name \"PCI-DSS-4.0\" --state \"Enabled\"\n\naz security regulatory-compliance-standards update \\\n  --name \"NIST-SP-800-53-R5\" --state \"Enabled\"\n\n",
      "# Standards can't be turned on with the Azure CLI. Assign them in the portal:\n# Defender for Cloud > Environment settings > your subscription > Security policies\n\n"
    ],
    [
      "az security contact create \\\n  --name \"SecurityTeam\" \\\n  --email \"security-ops@company.com\" \\\n  --phone \"+1-555-0199\" \\\n  --alert-notifications on \\\n  --alerts-to-admins on\n",
      "az security contact create \\\n  --name default \\\n  --emails \"security-ops@company.com\" \\\n  --phone \"+1-555-0199\" \\\n  --notifications-by-role '{\"state\":\"On\",\"roles\":[\"Owner\"]}' \\\n  --alert-notifications '{\"state\":\"On\",\"minimalSeverity\":\"High\"}'\n"
    ],
    [
      "az security automation create \\",
      "az security automation create_or_update \\"
    ],
    [
      "# Enable Just-In-Time VM access\naz security jit-policy create \\\n  --resource-group \"production-rg\" \\\n  --name \"jit-policy\" \\\n  --virtual-machines \"[{\n    \\\"id\\\":\\\"/subscriptions/SUB_ID/resourceGroups/production-rg/providers/Microsoft.Compute/virtualMachines/web-server-01\\\",\n    \\\"ports\\\":[\n      {\\\"number\\\":22,\\\"protocol\\\":\\\"TCP\\\",\\\"allowedSourceAddressPrefix\\\":\\\"*\\\",\\\"maxRequestAccessDuration\\\":\\\"PT3H\\\"},\n      {\\\"number\\\":3389,\\\"protocol\\\":\\\"TCP\\\",\\\"allowedSourceAddressPrefix\\\":\\\"*\\\",\\\"maxRequestAccessDuration\\\":\\\"PT3H\\\"}\n    ]\n  }]\"\n\n# Request JIT access when needed\naz security jit-policy initiate \\\n  --resource-group \"production-rg\" \\\n  --name \"jit-policy\" \\\n  --virtual-machines \"[{\n    \\\"id\\\":\\\"VM_ID\\\",\n    \\\"ports\\\":[{\\\"number\\\":22,\\\"endTimeUtc\\\":\\\"2026-02-23T15:00:00Z\\\",\\\"allowedSourceAddressPrefix\\\":\\\"10.0.1.50\\\"}]\n  }]\"\n",
      "# Enable JIT VM access policy (the Azure CLI can only list these, so this calls the REST API)\nJIT=\"https://management.azure.com/subscriptions/SUB_ID/resourceGroups/production-rg/providers/Microsoft.Security/locations/eastus/jitNetworkAccessPolicies/default\"\nVM=\"/subscriptions/SUB_ID/resourceGroups/production-rg/providers/Microsoft.Compute/virtualMachines/web-server-01\"\naz rest --method PUT --url \"$JIT?api-version=2020-01-01\" --body '{\n  \"kind\": \"Basic\",\n  \"properties\": {\"virtualMachines\": [{\n    \"id\": \"'\"$VM\"'\",\n    \"ports\": [\n      {\"number\": 22, \"protocol\": \"TCP\", \"allowedSourceAddressPrefix\": \"10.0.0.0/8\", \"maxRequestAccessDuration\": \"PT3H\"},\n      {\"number\": 3389, \"protocol\": \"TCP\", \"allowedSourceAddressPrefix\": \"10.0.0.0/8\", \"maxRequestAccessDuration\": \"PT1H\"}\n    ]\n  }]}\n}'\n\n# Request JIT access when needed\naz rest --method POST --url \"$JIT/initiate?api-version=2020-01-01\" --body '{\n  \"virtualMachines\": [{\n    \"id\": \"'\"$VM\"'\",\n    \"ports\": [{\"number\": 22, \"duration\": \"PT1H\", \"allowedSourceAddressPrefix\": \"10.0.1.50\"}]\n  }]\n}'\n"
    ]
  ],
  "securing-azure-with-microsoft-defender": [
    "replaced cloud commands that don't exist with the current ones",
    [
      "az security secure-score list",
      "az security secure-scores list"
    ],
    [
      "--assessment-name \"4fb67663",
      "--name \"4fb67663"
    ],
    [
      "az security contact create \\\n  --name default \\\n  --email \"soc-team@company.com\" \\\n  --alert-notifications \"on\" \\\n  --alerts-to-admins \"on\"\n",
      "az security contact create \\\n  --name default \\\n  --emails \"soc-team@company.com\" \\\n  --notifications-by-role '{\"state\":\"On\",\"roles\":[\"Owner\"]}' \\\n  --alert-notifications '{\"state\":\"On\",\"minimalSeverity\":\"High\"}'\n"
    ],
    [
      "az security automation create \\",
      "az security automation create_or_update \\"
    ],
    [
      "```powershell\n# Enable JIT VM access policy\naz security jit-policy create \\\n  --resource-group production-rg \\\n  --location eastus \\\n  --name default \\\n  --virtual-machines '[{\n    \"id\": \"/subscriptions/sub-id/resourceGroups/production-rg/providers/Microsoft.Compute/virtualMachines/web-server-01\",\n    \"ports\": [\n      {\"number\": 22, \"protocol\": \"TCP\", \"allowedSourceAddressPrefix\": \"10.0.0.0/8\", \"maxRequestAccessDuration\": \"PT3H\"},\n      {\"number\": 3389, \"protocol\": \"TCP\", \"allowedSourceAddressPrefix\": \"10.0.0.0/8\", \"maxRequestAccessDuration\": \"PT1H\"}\n    ]\n  }]'\n\n# Request JIT access\naz security jit-policy initiate \\\n  --resource-group production-rg \\\n  --location eastus \\\n  --name default \\\n  --virtual-machines '[{\n    \"id\": \"/subscriptions/sub-id/resourceGroups/production-rg/providers/Microsoft.Compute/virtualMachines/web-server-01\",\n    \"ports\": [{\"number\": 22, \"duration\": \"PT1H\", \"allowedSourceAddressPrefix\": \"203.0.113.10\"}]\n  }]'\n",
      "```bash\n# Enable JIT VM access policy (the Azure CLI can only list these, so this calls the REST API)\nJIT=\"https://management.azure.com/subscriptions/SUB_ID/resourceGroups/production-rg/providers/Microsoft.Security/locations/eastus/jitNetworkAccessPolicies/default\"\nVM=\"/subscriptions/SUB_ID/resourceGroups/production-rg/providers/Microsoft.Compute/virtualMachines/web-server-01\"\naz rest --method PUT --url \"$JIT?api-version=2020-01-01\" --body '{\n  \"kind\": \"Basic\",\n  \"properties\": {\"virtualMachines\": [{\n    \"id\": \"'\"$VM\"'\",\n    \"ports\": [\n      {\"number\": 22, \"protocol\": \"TCP\", \"allowedSourceAddressPrefix\": \"10.0.0.0/8\", \"maxRequestAccessDuration\": \"PT3H\"},\n      {\"number\": 3389, \"protocol\": \"TCP\", \"allowedSourceAddressPrefix\": \"10.0.0.0/8\", \"maxRequestAccessDuration\": \"PT1H\"}\n    ]\n  }]}\n}'\n\n# Request JIT access when needed\naz rest --method POST --url \"$JIT/initiate?api-version=2020-01-01\" --body '{\n  \"virtualMachines\": [{\n    \"id\": \"'\"$VM\"'\",\n    \"ports\": [{\"number\": 22, \"duration\": \"PT1H\", \"allowedSourceAddressPrefix\": \"10.0.1.50\"}]\n  }]\n}'\n"
    ],
    [
      "```powershell\n# Enable Defender for Servers Plan 2",
      "```bash\n# Enable Defender for Servers Plan 2"
    ],
    [
      "```powershell\n# Create AWS connector for CSPM",
      "```bash\n# Create AWS connector for CSPM"
    ],
    [
      "```powershell\n# Get current Secure Score",
      "```bash\n# Get current Secure Score"
    ],
    [
      "```powershell\n# Create workflow automation for high severity alerts",
      "```bash\n# Create workflow automation for high severity alerts"
    ],
    [
      "--extensions '[{\"name\":\"OnUploadMalwareScanning\",\"isEnabled\":\"True\",\n  \"additionalExtensionProperties\":{\"CapGBPerMonthPerStorageAccount\":\"5000\"}}]'",
      "--extensions name=OnUploadMalwareScanning isEnabled=True additionalExtensionProperties='{\"CapGBPerMonthPerStorageAccount\":\"5000\"}'"
    ]
  ],
  "building-cloud-siem-with-sentinel": [
    "replaced cloud commands that don't exist with the current ones",
    [
      "```powershell\n# Create Log Analytics workspace",
      "```bash\n# Create Log Analytics workspace"
    ],
    [
      "# Enable AWS CloudTrail connector\naz sentinel data-connector create \\\n  --resource-group security-rg \\\n  --workspace-name sentinel-workspace \\\n  --data-connector-id aws-cloudtrail \\\n  --kind AmazonWebServicesCloudTrail \\\n  --aws-cloud-trail-data-connector '{\n    \"awsRoleArn\": \"arn:aws:iam::123456789012:role/SentinelCloudTrailRole\",\n    \"dataTypes\": {\"logs\": {\"state\": \"Enabled\"}}\n  }'\n\n# Enable Azure AD sign-in and audit logs\naz sentinel data-connector create \\\n  --resource-group security-rg \\\n  --workspace-name sentinel-workspace \\\n  --data-connector-id azure-ad \\\n  --kind AzureActiveDirectory \\\n  --azure-active-directory '{\n    \"dataTypes\": {\n      \"alerts\": {\"state\": \"Enabled\"},\n      \"signinLogs\": {\"state\": \"Enabled\"},\n      \"auditLogs\": {\"state\": \"Enabled\"}\n    }\n  }'\n",
      "# Enable AWS CloudTrail connector\nWS=\"https://management.azure.com/subscriptions/SUB_ID/resourceGroups/security-rg/providers/Microsoft.OperationalInsights/workspaces/sentinel-workspace/providers/Microsoft.SecurityInsights\"\naz rest --method PUT --url \"$WS/dataConnectors/aws-cloudtrail?api-version=2024-09-01\" --body '{\n  \"kind\": \"AmazonWebServicesCloudTrail\",\n  \"properties\": {\n    \"awsRoleArn\": \"arn:aws:iam::123456789012:role/SentinelCloudTrailRole\",\n    \"dataTypes\": {\"logs\": {\"state\": \"Enabled\"}}\n  }\n}'\n\n# Enable Microsoft Entra ID Protection alerts. Sign-in and audit logs are sent separately:\n# Entra admin center > Monitoring > Diagnostic settings > send to this workspace\naz rest --method PUT --url \"$WS/dataConnectors/azure-ad?api-version=2024-09-01\" --body '{\n  \"kind\": \"AzureActiveDirectory\",\n  \"properties\": {\n    \"tenantId\": \"TENANT_ID\",\n    \"dataTypes\": {\"alerts\": {\"state\": \"Enabled\"}}\n  }\n}'\n"
    ],
    [
      "```powershell\n# Enable Microsoft Threat Intelligence connector\naz sentinel data-connector create \\\n  --resource-group security-rg \\\n  --workspace-name sentinel-workspace \\\n  --data-connector-id microsoft-ti \\\n  --kind MicrosoftThreatIntelligence \\\n  --microsoft-threat-intelligence '{\n    \"dataTypes\": {\"microsoftEmergingThreatFeed\": {\"lookbackPeriod\": \"2025-01-01T00:00:00Z\", \"state\": \"Enabled\"}}\n  }'\n",
      "```bash\n# Enable Microsoft Threat Intelligence connector\nWS=\"https://management.azure.com/subscriptions/SUB_ID/resourceGroups/security-rg/providers/Microsoft.OperationalInsights/workspaces/sentinel-workspace/providers/Microsoft.SecurityInsights\"\naz rest --method PUT --url \"$WS/dataConnectors/microsoft-ti?api-version=2024-09-01\" --body '{\n  \"kind\": \"MicrosoftThreatIntelligence\",\n  \"properties\": {\n    \"tenantId\": \"TENANT_ID\",\n    \"dataTypes\": {\"microsoftEmergingThreatFeed\": {\"lookbackPeriod\": \"2025-01-01T00:00:00Z\", \"state\": \"Enabled\"}}\n  }\n}'\n"
    ]
  ],
  "implementing-rapid7-insightvm-for-scanning": [
    "moved the Linux and macOS commands out of the PowerShell example",
    [
      "\n# Linux Agent Installation\nchmod",
      "```\n\n```bash\n# Linux Agent Installation\nchmod"
    ]
  ],
  "implementing-device-posture-assessment-in-zero-trust": [
    "moved the Linux and macOS commands out of the PowerShell example",
    [
      "\n# macOS Compliance Policy via Jamf Pro API\ncurl",
      "```\n\n```bash\n# macOS Compliance Policy via Jamf Pro API\ncurl"
    ]
  ]
};
Object.assign(AUDIT, CLOUD);

// Some guides have corrections in several lists, so join them.
for (const [name, [why, ...edits]] of [...Object.entries(TOOL_FIXES), ...Object.entries(SAMPLE_FIXES)]) {
  const [what, ...earlier] = AUDIT[name] ?? [];
  AUDIT[name] = [[what, why].filter(Boolean).join("; "), ...earlier, ...edits];
}

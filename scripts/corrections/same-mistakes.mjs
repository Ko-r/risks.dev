// Corrections to guides that had the same mistakes as the 20 guides in featured.mjs,
// on December 26, 2026. Used by ../fix-guides.mjs, which describes the format.
// Every change was checked against the maker's own documentation or code that day.
// The Docker commands were run against a real daemon (Docker 29.10.2).
export const SAME_DATE = "December 26, 2026";

const r = String.raw;
const all = (from, to) => [from, to, true];

// Docker's signing service for Docker Hub closed on December 8, 2026: https://docs.docker.com/engine/security/trust/
const TRUST = "Docker has retired Content Trust: its signing service for Docker Hub closed on December 8, 2026, and current Docker versions have no `docker trust` command. They also ignore `DOCKER_CONTENT_TRUST=1`, so that setting no longer protects you. Sign images with [Cosign](https://docs.sigstore.dev/cosign/signing/overview/) instead, and check the signature before you run one:";
const COSIGN = r`# Make a key pair once, and keep cosign.key secret
cosign generate-key-pair

# Sign an image by its digest
cosign sign --key cosign.key myregistry.com/myapp@sha256:DIGEST

# Check the signature before you run the image
cosign verify --key cosign.pub myregistry.com/myapp@sha256:DIGEST
`;
const BENCH_MOUNTS = r`  -v /etc:/etc:ro \
  -v /usr/bin/containerd:/usr/bin/containerd:ro \
  -v /usr/bin/runc:/usr/bin/runc:ro \
  -v /usr/lib/systemd:/usr/lib/systemd:ro \
  -v /var/lib:/var/lib:ro \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
`;
const HIVE = "said that TheHive is no longer open source";
const HIVE_PLANS = "TheHive no longer is: it has paid plans, and a free Community edition for non-commercial use";
// ATT&CK 20 calls the tactic Defense Evasion "Stealth". Sigma's own rules use the new name.
const TAGS = "corrected the tactic tags of the Sigma rules, which Sigma's own check rejects";

// GitHub runs actions on Node 24 since June 16, 2026, and removed Node 20 on September 23, 2026. The new versions are the latest
// ones on December 26, 2026. Every input in the workflows below was checked in the action.yml of that version
const OLD_ACTIONS = "updated GitHub actions built for Node 20, which GitHub has removed";
const CHECKOUT = all("actions/checkout@v4", "actions/checkout@v7");
const ARTIFACT = all("actions/upload-artifact@v4", "actions/upload-artifact@v7");
const SARIF = all("codeql-action/upload-sarif@v3", "codeql-action/upload-sarif@v4");
const RESULTS = "    permissions:\n      contents: read\n      security-events: write  # To upload the results\n";
// The commit is release v0.36.0. With format sarif, this action leaves out the severity setting, so its exit-code would count everything
const trivy = (version, indent = "        ") => all(`${indent}uses: aquasecurity/trivy-action@${version}\n`, `${indent}# Fixed to release v0.36.0, because a tag or branch can be changed later\n${indent}uses: aquasecurity/trivy-action@ed142fd0673e97e23eac54620cfb913e5ce36c25\n`);
const LIMIT = "limit-severities-for-sarif: true  # Without this, every severity counts\n";
const LIMITED = "corrected the Trivy step, which failed on every severity instead of only the high ones";
const NO_TFSEC_SOFT_FAIL = "          # Leave out soft_fail: this action reads any value as yes, even false\n";

export const SAME = {
  // Docker's pages on remote access, user namespaces, live restore and Content Trust, moby's systemd service file, gVisor's
  // platform page, and tests with a real daemon: the old settings didn't start, the new ones do and pass Docker Bench
  "hardening-docker-daemon-configuration": ["corrected settings that stop Docker from starting, what turning off traffic between containers covers, checks that showed nothing, and an outdated Docker Bench image; and replaced Docker Content Trust, which has been shut down, with Cosign",
    [`  "seccomp-profile": "/etc/docker/seccomp/default.json",\n`, ""],
    [`  "default-runtime": "runc",
  "runtimes": {
    "runsc": {
      "path": "/usr/local/bin/runsc",
      "runtimeArgs": ["--platform=ptrace"]
    }
  }
}
`, `  "default-runtime": "runc"\n}\n`],
    ["## Setting-by-Setting Explanation\n", "Check the file before each restart, because Docker doesn't start with a mistake in it:\n\n```bash\nsudo dockerd --validate --config-file /etc/docker/daemon.json\nsudo systemctl restart docker\n```\n\nYou don't need a line for seccomp: Docker uses its own default profile unless you turn it off. To run containers in [gVisor](https://gvisor.dev/docs/user_guide/quick_start/docker/), install it first and let `sudo runsc install` add its runtime to this file.\n\n## Setting-by-Setting Explanation\n"],
    ["Prevents containers on the default bridge network from communicating. Each container must use explicit `--link` or user-defined networks with published ports.", "Stops containers on the default bridge network from reaching each other. It doesn't cover networks that you create: containers in the same one can reach each other on every port, published or not. So give each group of containers that belongs together its own network."],
    ["This prevents a container breakout from gaining root on the host.\n", "This prevents a container breakout from gaining root on the host.\n\nTurn it on before you put a host to use. On a host that's already running containers, it hides the existing images, containers and volumes until you turn it off again.\n"],
    all("# Output: dockremap:100000:65536\n", "# Output, for example: dockremap:165536:65536\n"),
    ["# uid=0(root) gid=0(root) -- but host UID is 100000+\n", "# uid=0(root) gid=0(root) -- but on the host it's the first number from the files above\n"],
    ["Keeps containers running during daemon downtime, enabling daemon upgrades without container restart.", "Keeps containers running while the daemon is down, for example during an upgrade to a new patch release. It doesn't cover upgrades to a new major version, or Swarm services."],
    ["### Configure daemon.json for TLS\n", "### Configure daemon.json for TLS\n\nAdd these lines to the file above:\n"],
    [r`  "tlskey": "/etc/docker/tls/server-key.pem",
  "hosts": ["unix:///var/run/docker.sock", "tcp://0.0.0.0:2376"]
}
` + "```\n", r`  "tlskey": "/etc/docker/tls/server-key.pem"
}
` + "```\n\nLeave `hosts` out of this file on a server with systemd. Docker's service already sets it, and Docker doesn't start when both do. Run `sudo systemctl edit docker.service` and add the address there. Use the server's own internal address instead of `0.0.0.0`, and let your firewall allow port 2376 only from the machines that need it:\n\n```ini\n[Service]\nExecStart=\nExecStart=/usr/bin/dockerd -H fd:// -H tcp://10.0.0.5:2376 --containerd=/run/containerd/containerd.sock\n```\n\n```bash\nsudo systemctl daemon-reload\nsudo systemctl restart docker\n```\n"],
    ["# Rootless: true\n", "# rootless (under Security Options)\n"],
    ["## Content Trust (Image Signing)\n\n```bash\n" + r`# Enable Docker Content Trust
export DOCKER_CONTENT_TRUST=1

# Pull only signed images
docker pull library/alpine:3.18
# Will fail if image is not signed

# Sign and push image
docker trust sign myregistry/myapp:1.0
`, `## Image Signing\n\n${TRUST}\n\n` + "```bash\n" + COSIGN],
    ["# View default seccomp profile\n", "# See which seccomp profile Docker uses (builtin is its own default)\n"],
    [`# Verify seccomp is enabled
docker inspect --format='{{.HostConfig.SecurityOpt}}' container_name
`, `# Check that seccomp is on in a running container (2 means on)
docker exec container_name grep Seccomp: /proc/1/status
`],
    [`# Use custom AppArmor profile
docker run --security-opt apparmor=docker-custom alpine

# Load custom profile
sudo apparmor_parser -r /etc/apparmor.d/docker-custom
`, `# Load your own profile first
sudo apparmor_parser -r /etc/apparmor.d/docker-custom

# Then use it for a container
docker run --security-opt apparmor=docker-custom alpine
`],
    [r`# Audit with Docker Bench
docker run --rm --net host --pid host \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v /etc:/etc:ro \
  docker/docker-bench-security
`, r`# Audit with Docker Bench. Build it yourself, because the image on Docker Hub is out of date
git clone https://github.com/docker/docker-bench-security.git
docker build --no-cache -t docker-bench-security docker-bench-security
docker run --rm --net host --pid host --userns host --cap-add audit_control \
${BENCH_MOUNTS}  --label docker_bench_security \
  docker-bench-security
`],
    ["5. **Enable content trust** - Only pull signed images\n", "5. **Sign your images** - Check the signature with Cosign before you run one\n"],
  ],
  "hardening-docker-containers-for-production": ["replaced Docker Content Trust, which has been shut down, with Cosign",
    ["- **Auditability**: Enable content trust, log all container activity", "- **Auditability**: Sign images, log all container activity"],
    ["### Step 4: Enable Docker Content Trust\n\n```bash\n" + r`export DOCKER_CONTENT_TRUST=1
export DOCKER_CONTENT_TRUST_SERVER=https://notary.example.com

# Sign and push image
docker trust sign myregistry.com/myapp:v1.0.0

# Verify image signature before pull
docker trust inspect --pretty myregistry.com/myapp:v1.0.0
`, `### Step 4: Sign Images\n\n${TRUST}\n\n` + "```bash\n" + COSIGN],
    ["  -e DOCKER_CONTENT_TRUST=$DOCKER_CONTENT_TRUST \\\n", ""],
    ["| Content trust | DOCKER_CONTENT_TRUST=1 | 4.5 |", "| Signed images | Cosign (the benchmark still names Docker Content Trust) | 4.5 |"],
  ],
  // The tool's own README and code, run against a real daemon: it prints PASS, WARN, INFO and NOTE, and needs the host's folders
  "performing-docker-bench-security-assessment": ["corrected a fix that overwrote Docker's settings file and then stopped Docker from starting, counts that could never find a problem, an outdated Docker Bench image, the JSON output, the check numbers, and a schedule that didn't run",
    ["to generate a compliance report with pass/fail/warn results.", "to generate a report with pass, warn, info and note results."],
    ["- Docker Bench Security script or container image\n", "- Git, to get Docker Bench Security\n- `jq`, to change Docker's settings file safely\n"],
    [r`# Run as a container (recommended)
docker run --rm --net host --pid host --userns host --cap-add audit_control \
  -e DOCKER_CONTENT_TRUST=$DOCKER_CONTENT_TRUST \
${BENCH_MOUNTS}  --label docker_bench_security \
  docker/docker-bench-security

# Run with JSON output
docker run --rm --net host --pid host --userns host --cap-add audit_control \
  -v /etc:/etc:ro \
  -v /var/lib:/var/lib:ro \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  docker/docker-bench-security -l /dev/stdout 2>/dev/null | tee docker-bench-results.json

# Run specific sections only
docker run --rm --net host --pid host --userns host \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  docker/docker-bench-security -c container_images,container_runtime
`, r`# Build the image yourself, because the one on Docker Hub is out of date
git clone https://github.com/docker/docker-bench-security.git
docker build --no-cache -t docker-bench-security docker-bench-security

# Run it. The results also go to bench-results/bench.log, and as JSON to bench.log.json
mkdir -p bench-results
docker run --rm --net host --pid host --userns host --cap-add audit_control \
${BENCH_MOUNTS}  -v "$PWD/bench-results:/results" \
  --label docker_bench_security \
  docker-bench-security -b -l /results/bench.log

# Run specific sections only
docker run --rm --net host --pid host --userns host \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  --label docker_bench_security \
  docker-bench-security -b -c container_images,container_runtime
`],
    ["### Step 2: Interpret Results\n", "### Step 2: Interpret Results\n\n`WARN` is a failed check. `NOTE` and `INFO` need a person to look at them. There is no `FAIL`. The numbers follow CIS Docker Benchmark 1.6.0, and newer versions number some checks differently.\n"],
    [`[PASS] 1.1.1 - Ensure a separate partition for containers has been created
[WARN] 1.1.2 - Ensure only trusted users are allowed to control Docker daemon
[PASS] 1.1.3 - Ensure auditing is configured for the Docker daemon
`, `[PASS] 1.1.1 - Ensure a separate partition for containers has been created (Automated)
[INFO] 1.1.2 - Ensure only trusted users are allowed to control Docker daemon (Automated)
[WARN] 1.1.3 - Ensure auditing is configured for the Docker daemon (Automated)
`],
    [`[FAIL] 2.1 - Run the Docker daemon as a non-root user
[PASS] 2.2 - Ensure network traffic is restricted between containers on the default bridge
`, `[NOTE] 2.1 - Run the Docker daemon as a non-root user, if possible (Manual)
[WARN] 2.2 - Ensure network traffic is restricted between containers on the default bridge (Scored)
`],
    [`# Fix 2.2: Restrict inter-container communication
echo '{"icc": false}' | sudo tee /etc/docker/daemon.json

# Fix 2.17: Restrict containers from acquiring new privileges
echo '{"no-new-privileges": true}' | sudo tee -a /etc/docker/daemon.json

# Fix 5.3: Restrict Linux kernel capabilities
# Use --cap-drop ALL in docker run commands

# Fix 5.12: Mount container's root filesystem as read only
# Use --read-only flag in docker run commands

# Restart Docker daemon after configuration changes
sudo systemctl restart docker
`, `# Fix 2.2 and 2.14: Restrict traffic between containers, and stop them from acquiring new privileges.
# This adds both settings to Docker's settings file and keeps the ones that are there
[ -f /etc/docker/daemon.json ] || echo '{}' | sudo tee /etc/docker/daemon.json
sudo cp /etc/docker/daemon.json /etc/docker/daemon.json.bak
jq '. + {"icc": false, "no-new-privileges": true}' /etc/docker/daemon.json > daemon.json.new
sudo dockerd --validate --config-file daemon.json.new && sudo cp daemon.json.new /etc/docker/daemon.json

# Fix 5.4: Restrict Linux kernel capabilities
# Use --cap-drop ALL in docker run commands, and add back only what the app needs

# Fix 5.13: Mount container's root filesystem as read only
# Use --read-only flag in docker run commands

# Restart Docker daemon after configuration changes. This stops your containers, unless live restore is on
sudo systemctl restart docker
`],
    ["```yaml\n" + `# docker-compose for scheduled assessment
version: '3.8'
services:
  bench-security:
    image: docker/docker-bench-security
    network_mode: host
    pid: host
    userns_mode: host
    cap_add:
      - audit_control
    volumes:
      - /etc:/etc:ro
      - /var/lib:/var/lib:ro
      - /var/run/docker.sock:/var/run/docker.sock:ro
      - ./results:/results
    command: -l /results/bench-$(date +%Y%m%d).log
    deploy:
      restart_policy:
        condition: none
`, "```bash\n" + r`sudo mkdir -p /var/log/docker-bench
sudo tee /usr/local/sbin/docker-bench.sh > /dev/null << 'EOF'
#!/bin/sh
docker run --rm --net host --pid host --userns host --cap-add audit_control \
${BENCH_MOUNTS}  -v /var/log/docker-bench:/results \
  --label docker_bench_security \
  docker-bench-security -b -l "/results/bench-$(date +%Y%m%d).log" > /dev/null
EOF
sudo chmod 755 /usr/local/sbin/docker-bench.sh

# Run it every Monday at 6:00
echo '0 6 * * 1 root /usr/local/sbin/docker-bench.sh' | sudo tee /etc/cron.d/docker-bench
`],
    [`# Verify remediation
docker run --rm docker/docker-bench-security 2>&1 | grep -E "(PASS|FAIL|WARN)" | sort | uniq -c

# Count results by type
docker run --rm docker/docker-bench-security 2>&1 | grep -c "PASS"
docker run --rm docker/docker-bench-security 2>&1 | grep -c "FAIL"
docker run --rm docker/docker-bench-security 2>&1 | grep -c "WARN"
`, r`# Count the results by type
grep -oE '^\[[A-Z]+\]' bench-results/bench.log | sort | uniq -c

# List what still needs work
grep '^\[WARN\]' bench-results/bench.log

# After a fix, run one check again, such as 2.2
docker run --rm --net host --pid host --userns host \
  -v /etc:/etc:ro \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  --label docker_bench_security \
  docker-bench-security -b -c check_2_2
`],
  ],
  // AWS: revoking role sessions, aws:TokenIssueTime, GuardDuty's IAM findings and Logs Insights functions. Microsoft: signIn filters and
  // revoking access. Google: Event Threat Detection's findings, compromised credentials and the Logging query language
  "detecting-compromised-cloud-credentials": ["corrected the steps that end an intruder's sessions, which left newer sessions, role sessions and old passwords working, and searches for Google Cloud and Microsoft Entra that couldn't find anything",
    ["- Azure Defender for Identity and Entra ID Protection configured\n", "- Microsoft Entra ID Protection configured, and Microsoft Defender for Identity if you have an on-premises Active Directory\n"],
    [`          "CredentialAccess:IAMUser/AnomalousBehavior",\n`, `          "CredentialAccess:IAMUser/AnomalousBehavior",\n          "CredentialAccess:IAMUser/CompromisedCredentials",\n`],
    [`    | stats count() by userIdentity.userName, sourceIPAddress
    | sort count desc
`, `    | stats count(*) as logins by userIdentity.userName, sourceIPAddress
    | sort logins desc
`],
    ["            count_distinct(sourceIPAddress) as unique_ips", "            countDistinct(sourceIPAddress) as unique_ips"],
    ["# Check for risky sign-ins\naz rest", "# The last 7 days. Entra keeps sign-in logs for 30 days, or 7 with the free edition\nSINCE=$(date -u -d \"7 days ago\" +%Y-%m-%dT%H:%M:%SZ)\n\n# Check for risky sign-ins\naz rest"],
    [r`\$filter=riskLevelDuringSignIn ne 'none' and createdDateTime ge 2026-02-16T00:00:00Z&`, r`\$filter=(riskLevelDuringSignIn eq 'low' or riskLevelDuringSignIn eq 'medium' or riskLevelDuringSignIn eq 'high') and createdDateTime ge $SINCE&`],
    ["(r:r eq 'anonymizedIPAddress') and createdDateTime ge 2026-02-22T00:00:00Z\"", "(r:r eq 'anonymizedIPAddress') and createdDateTime ge $SINCE\""],
    ["# List users flagged as compromised by Identity Protection\n", "# List users flagged as compromised by Identity Protection.\n# If this answers 403, use an app or Graph session that has the IdentityRiskyUser.Read.All permission\n"],
    ["eq 'Consent to application' and activityDateTime ge 2026-02-16T00:00:00Z\"", "eq 'Consent to application' and activityDateTime ge $SINCE\""],
    [r`(category=\"ANOMALOUS_CALLER_LOCATION\" OR category=\"SUSPICIOUS_LOGIN\" OR category=\"CREDENTIAL_ACCESS\")`, r`(category=\"Initial Access: Leaked Service Account Key Used\" OR category=\"Initial Access: Suspicious Login Blocked\" OR category=\"Evasion: Access from Anonymizing Proxy\" OR category=\"Persistence: New Geography\")`],
    [`  protoPayload.authenticationInfo.principalEmail:*@*.iam.gserviceaccount.com
  AND protoPayload.requestMetadata.callerIp!=("10." OR "172." OR "192.168.")
  AND timestamp>="2026-02-22T00:00:00Z"
' --limit=100`, `  protoPayload.authenticationInfo.principalEmail:"gserviceaccount.com"
  AND protoPayload.requestMetadata.callerIp:*
  AND NOT protoPayload.requestMetadata.callerIp=("private" OR "gce-internal-ip")
  AND NOT ip_in_net(protoPayload.requestMetadata.callerIp, "10.0.0.0/8")
  AND NOT ip_in_net(protoPayload.requestMetadata.callerIp, "172.16.0.0/12")
  AND NOT ip_in_net(protoPayload.requestMetadata.callerIp, "192.168.0.0/16")
' --freshness=1d --limit=100`],
    [`# Detect API calls from Tor exit nodes
gcloud logging read '
  protoPayload.requestMetadata.callerIp:("185." OR "198." OR "45.")
  AND protoPayload.authenticationInfo.principalEmail:*@company.com
  AND timestamp>="2026-02-22T00:00:00Z"
' --limit=50 --format=json
`, `# List everything that one account did, for example after a finding about an anonymizing proxy (Tor)
gcloud logging read '
  protoPayload.authenticationInfo.principalEmail="USER@company.com"
' --freshness=7d --limit=50 --format=json
`],
    [`  protoPayload.methodName="google.iam.admin.v1.CreateServiceAccountKey"
  AND timestamp>="2026-02-16T00:00:00Z"
' --format=`, `  protoPayload.methodName="google.iam.admin.v1.CreateServiceAccountKey"
' --freshness=7d --format=`],
    [`    """Detect same identity used from distant locations in short timeframe."""`, `    """Detect the same identity used from two addresses within an hour, in any cloud.
    Look up where both addresses are before you call it impossible travel."""`],
    [`        key = f"{user}_{cloud}"
        if key not in user_events:
`, `        key = user
        if key not in user_events:
`],
    [r`# AWS: Invalidate temporary role credentials by updating role trust policy
aws iam update-assume-role-policy`, r`# AWS: Take away the console password, or the intruder can sign in again
aws iam delete-login-profile --user-name COMPROMISED_USER

# AWS: Stop new sessions of a role by replacing its trust policy. Sessions it already has go on
aws iam update-assume-role-policy`],
    [r`# AWS: Revoke all sessions for an IAM user
aws iam put-user-policy --user-name COMPROMISED_USER \
  --policy-name RevokeOldSessions \
  --policy-document '{
    "Version":"2012-10-17",
    "Statement":[{
      "Effect":"Deny",
      "Action":"*",
      "Resource":"*",
      "Condition":{"DateLessThan":{"aws:TokenIssueTime":"2026-02-23T10:00:00Z"}}
    }]
  }'
`, r`# AWS: End the sessions that the role and the user already have. The date must be the current time,
# because only sessions from before it are blocked. This doesn't stop access keys: see the first command
REVOKE='{
    "Version":"2012-10-17",
    "Statement":[{
      "Effect":"Deny",
      "Action":"*",
      "Resource":"*",
      "Condition":{"DateLessThan":{"aws:TokenIssueTime":"'"$(date -u +%Y-%m-%dT%H:%M:%SZ)"'"}}
    }]
  }'
aws iam put-role-policy --role-name COMPROMISED_ROLE \
  --policy-name RevokeOldSessions --policy-document "$REVOKE"
aws iam put-user-policy --user-name COMPROMISED_USER \
  --policy-name RevokeOldSessions --policy-document "$REVOKE"
`],
    [r`# Azure: Revoke all sign-in sessions
az rest`, r`# Azure: Block the account, then revoke all sign-in sessions. Some apps can keep access for up to an hour
az ad user update --id COMPROMISED_USER_ID --account-enabled false
az rest`],
    [r`# Azure: Force password reset
az ad user update --id COMPROMISED_USER_ID --force-change-password-next-sign-in true
`, r`# Azure: Force password reset. Set a new password too, or the stolen one still works for the next sign-in
az ad user update --id COMPROMISED_USER_ID \
  --password "NEW_RANDOM_PASSWORD" --force-change-password-next-sign-in true
`],
    ["# GCP: Disable service account\n", "# GCP: Disable service account. This also blocks access tokens that it already gave out.\n# Leave it off for at least an hour, until those tokens have expired\n"],
    ["temporary credentials revoked by adding a deny-all policy for tokens issued before the compromise was detected.", "temporary credentials revoked by adding a deny-all policy for tokens issued before the moment you add it, not before the compromise was detected: a session that started in between would go on."],
  ],
  // The distroless README, support policy and registry, and builds of all four examples
  "implementing-container-image-minimal-base-with-distroless": ["moved the examples from Debian 12 images, which no longer get updates, to Debian 13, with build images that match",
    all("-debian12", "-debian13"),
    ["## Available Distroless Images\n", "## Available Distroless Images\n\nThese are based on Debian 13. The images for Debian 12 no longer get updates, so replace them.\n"],
    ["needing glibc | ~20MB |", "needing glibc | ~25MB |"],
    ["needing libstdc++ | ~25MB |", "needing libstdc++ | ~28MB |"],
    ["| ~220MB |", "| ~190MB |"],
    ["Python 3 applications | ~50MB |", "Python 3 applications | ~60MB |"],
    ["| `gcr.io/distroless/nodejs22-debian13` | Node.js 22 applications | ~130MB |", "| `gcr.io/distroless/nodejs24-debian13` | Node.js 24 applications | ~155MB |"],
    ["FROM golang:1.22-bookworm AS builder", "FROM golang:1.27-trixie AS builder"],
    ["# Build stage\nFROM python:3.12-bookworm AS builder", "# Build stage. Python must match the runtime image: Debian 13 has 3.13\nFROM python:3.13-trixie AS builder"],
    ["FROM node:22-bookworm AS builder", "FROM node:24-trixie AS builder"],
    ["RUN npm ci --production\n", "RUN npm ci --omit=dev\n"],
    ["FROM gcr.io/distroless/nodejs22-debian13:nonroot", "FROM gcr.io/distroless/nodejs24-debian13:nonroot"],
  ],
  "performing-container-image-hardening": ["replaced a base image that no longer gets updates and a Docker Bench image that doesn't exist, and corrected the last two checks, which never ran in the image",
    ["FROM golang:1.22 AS builder", "FROM golang:1.27 AS builder"],
    ["FROM gcr.io/distroless/static-debian12:nonroot", "FROM gcr.io/distroless/static-debian13:nonroot"],
    [r`# Check CIS Docker Benchmark compliance
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
  aquasec/docker-bench-security

# Verify no root processes
docker run --rm hardened-app:latest whoami
# Expected: appuser (NOT root)

# Verify read-only filesystem
docker run --rm hardened-app:latest touch /test 2>&1
# Expected: Read-only file system error
`, r`# Check CIS Docker Benchmark compliance. Build the tool yourself, because the image on Docker Hub is out of date
git clone https://github.com/docker/docker-bench-security.git
docker build --no-cache -t docker-bench-security docker-bench-security
docker run --rm --net host --pid host --userns host --cap-add audit_control \
${BENCH_MOUNTS}  --label docker_bench_security \
  docker-bench-security

# Verify that the app doesn't run as root
docker run --rm --entrypoint whoami hardened-app:latest
# Expected: appuser (NOT root)

# Verify that nothing can be written with a read-only filesystem
docker run --rm --read-only --entrypoint touch hardened-app:latest /test
# Expected: Read-only file system error
`],
  ],
  // Harbor's release notes for 2.9, its Helm chart's values.yaml, its API description and its page on content trust
  "securing-container-registry-with-harbor": ["removed Notary, which Harbor dropped in version 2.9; corrected the encryption key setting, which Harbor's Helm chart ignored; and corrected the signature check, which blocks pulls, not pushes",
    ["Cosign and Notary content trust policies", "Cosign and Notation content trust policies"],
    ["image signing (Notary/Cosign)", "image signing (Cosign/Notation)"],
    ["      notarySecretName: harbor-tls\n", ""],
    ["      notary: notary.example.com\n", ""],
    [`  autoScan: true

notary:
  enabled: true

core:
  secretKey: "<32-char-secret>"
`, `
# Harbor encrypts stored passwords with this key. Without it, the chart uses a default that everyone knows
secretKey: "<16-character-secret>"
`],
    ["# Enable content trust at project level\n", "# Only allow pulls of images that have a Cosign signature.\n# enable_content_trust is the same for Notation. With both on, an image needs both signatures\n"],
    [`      "enable_content_trust": "true",\n`, ""],
    ["# Sign image with Cosign\n", "# Sign image with Cosign. Harbor recognizes signatures from Cosign 3 since version 2.15. With an older Harbor, use Cosign 2\n"],
    [`# Verify content trust enforcement
DOCKER_CONTENT_TRUST=0 docker push harbor.example.com/production/unsigned:latest
# Expected: Push rejected due to content trust policy
`, `# Verify content trust enforcement. Harbor accepts an unsigned image, but nobody can pull it
docker push harbor.example.com/myproject/unsigned:latest
docker pull harbor.example.com/myproject/unsigned:latest
# Expected: The pull fails with "The image is not signed by cosign."
`],
  ],
  // Prowler 5.55's own code and sample output, and Microsoft's page on Defender for Cloud's plans
  "implementing-cloud-vulnerability-posture-management": ["corrected the Prowler options and the script that collects its results, which couldn't read them; and said that the Defender CSPM command turns on a paid plan",
    ["# Enable Defender for Cloud free tier\n", "# Turn on Defender CSPM. This is the paid plan. The free one, Foundational CSPM, has fewer features\n"],
    ["prowler aws --output-formats json-ocsf,csv,html\n", "prowler aws --output-formats json-ocsf csv html\n"],
    ["# Run CIS Benchmark compliance check\nprowler aws --compliance cis_1.5_aws\n", "# Run CIS Benchmark compliance check. This lists the versions that your Prowler has\nprowler aws --list-compliance\nprowler aws --compliance cis_5.0_aws\n"],
    ["    return result.returncode == 0\n", "    # Prowler ends with 3 when it finished and found problems\n    return result.returncode in (0, 3)\n"],
    [`        json_files = list(Path(scan_dir).glob("*.json"))
        for jf in json_files:
            with open(jf, "r") as f:
                for line in f:
                    try:
                        finding = json.loads(line.strip())
                        all_findings.append(finding)
                    except json.JSONDecodeError:
                        continue
`, `        # Each file is one list with every check, so keep only the failed ones
        for jf in Path(scan_dir).glob("*.ocsf.json"):
            with open(jf, "r", encoding="utf-8") as f:
                all_findings.extend(x for x in json.load(f) if x.get("status_code") == "FAIL")
`],
    [`        provider = f.get("cloud_provider", "unknown")
        service = f.get("service_name", "unknown")
`, `        provider = f.get("cloud", {}).get("provider", "unknown")
        service = f["resources"][0]["group"]["name"] if f.get("resources") else "unknown"
`],
  ],
  // AWS's page on the CloudWatch controls, its page on CloudTrail Lake, and the benchmark's numbers in Prowler 5.55
  "implementing-cloud-trail-log-analysis": ["corrected the error codes for denied calls, which missed the ones from EC2, and a filter that also hid public addresses; updated the CIS numbers; and said that CloudTrail Lake is closed to new customers",
    ["-- Find API calls from Tor exit nodes or unusual IPs\n", "-- Find API calls from public addresses. Compare them with what's usual for you\n"],
    ["  AND sourceipaddress NOT LIKE '172.%'\n", r`  AND NOT regexp_like(sourceipaddress, '^172\.(1[6-9]|2[0-9]|3[01])\.')` + "\n"],
    ["WHERE errorcode IN ('AccessDenied', 'UnauthorizedAccess', 'Client.UnauthorizedAccess')\n", "WHERE (errorcode LIKE '%UnauthorizedOperation' OR errorcode LIKE 'AccessDenied%')\n"],
    ["# CIS 3.1: Unauthorized API calls alarm\n", "# The numbers are those of CIS version 5.0. In version 7 they start with 5, such as 5.1\n# CIS 4.1: Unauthorized API calls alarm\n"],
    [`($.errorCode = "*UnauthorizedAccess")`, `($.errorCode = "*UnauthorizedOperation")`],
    ["# CIS 3.3: Root account usage alarm\n", "# CIS 4.3: Root account usage alarm\n"],
    ["# CIS 3.4: IAM policy changes alarm\n", "# CIS 4.4: IAM policy changes alarm\n"],
    ["# CIS 3.5: CloudTrail configuration changes alarm\n", "# CIS 4.5: CloudTrail configuration changes alarm\n"],
    ["enabling SQL-based queries without managing Athena tables or S3 data |", "enabling SQL-based queries without managing Athena tables or S3 data. Closed to new customers since May 31, 2026 |"],
    ["and 7-year retention\n", "and 7-year retention (closed to new customers since May 31, 2026)\n"],
    ["use CloudTrail Lake or CloudWatch Logs Insights rather than", "use CloudWatch Logs Insights, or CloudTrail Lake if you already have it, rather than"],
  ],
  "performing-cloud-forensics-with-aws-cloudtrail": ["said that CloudTrail Lake is closed to new customers",
    ["| CloudTrail Lake | Advanced event data store with SQL query support |", "| CloudTrail Lake | Advanced event data store with SQL query support (closed to new customers since May 31, 2026) |"],
  ],
  // Splunk's and Elastic's own detection rules, Microsoft's hunting queries and the columns of the DeviceEvents table
  "implementing-siem-use-cases-for-detection": ["corrected the three LSASS searches, which looked at programs that start instead of programs that open another one's memory, so they found nothing",
    ["**Splunk ES Correlation Search:**\n```spl\n" + `| tstats summariesonly=true count from datamodel=Endpoint.Processes
  where Processes.process_name="lsass.exe"
  by Processes.dest, Processes.user, Processes.process_name,
     Processes.parent_process_name, Processes.parent_process
| \`drop_dm_object_name(Processes)\`
| lookup lsass_access_whitelist parent_process AS parent_process OUTPUT is_whitelisted
| where isnull(is_whitelisted) OR is_whitelisted!="true"
| \`credential_dumping_lsass_filter\`
` + "```\n\nOr using raw Sysmon data:\n```spl\n", "**Splunk ES Correlation Search:**\n\nThis uses raw Sysmon data. The `Endpoint.Processes` data model only shows programs that start, not one that opens another one's memory:\n```spl\n"],
    [`process where event.type == "access" and
  process.name == "lsass.exe" and
  not process.executable : (`, r`process where host.os.type == "windows" and event.code == "10" and
  winlog.event_data.TargetImage : "?:\\Windows\\System32\\lsass.exe" and
  winlog.event_data.GrantedAccess : ("0x1010", "0x1038", "0x1fffff", "0x40") and
  not process.executable : (`],
    [`DeviceProcessEvents
| where Timestamp > ago(1h)
| where FileName == "lsass.exe"
| where ActionType == "ProcessAccessed"
| where InitiatingProcessFileName !in ("svchost.exe", "csrss.exe", "MsMpEng.exe")
| project Timestamp, DeviceName, InitiatingProcessFileName,
          InitiatingProcessCommandLine, AccountName
`, `DeviceEvents
| where TimeGenerated > ago(1h)
| where ActionType == "OpenProcessApiCall"
| where FileName =~ "lsass.exe"
| where InitiatingProcessFileName !in~ ("svchost.exe", "csrss.exe", "MsMpEng.exe")
| project TimeGenerated, DeviceName, InitiatingProcessFileName,
          InitiatingProcessCommandLine, InitiatingProcessAccountName
`],
  ],
  // Splunk's add-on pages for Microsoft 365, and Microsoft's list of audited activities
  "investigating-insider-threat-indicators": ["corrected the Splunk searches for downloads and for email, which used event names, a source type and fields that don't exist",
    [`Operation IN ("FileDownloaded", "FileSynced")
UserId="jsmith@company.com" earliest=-30d
| stats count AS downloads, sum(eval(if(isnotnull(FileSize), FileSize, 0))) AS total_bytes,
        dc(SourceFileName) AS unique_files
  by UserId, SiteUrl, _time
| bin _time span=1d
`, `Operation IN ("FileDownloaded", "FileSyncDownloadedFull", "FileSyncDownloadedPartial")
UserId="jsmith@company.com" earliest=-30d
| bin _time span=1d
| stats count AS downloads, sum(eval(if(isnotnull(FileSize), FileSize, 0))) AS total_bytes,
        dc(SourceFileName) AS unique_files
  by UserId, SiteUrl, _time
`],
    ["**Email-Based Exfiltration:**\n", "**Email-Based Exfiltration:**\n\nThis uses the fields of the Splunk Add-on for Microsoft Office 365. Its message trace doesn't show attachments, so look at how much went outside the company:\n"],
    [`index=email sourcetype="o365:messageTrace"
SenderAddress="jsmith@company.com"
| eval is_external = if(match(RecipientAddress, "@company\\.com$"), 0, 1)
| eval has_attachment = if(isnotnull(AttachmentName), 1, 0)
| stats count AS total_emails,
        sum(is_external) AS external_emails,
        sum(has_attachment) AS with_attachments,
        sum(eval(if(is_external=1 AND has_attachment=1, 1, 0))) AS external_with_attach,
        sum(Size) AS total_size_bytes
  by SenderAddress
| eval external_attach_pct = round(external_with_attach / total_emails * 100, 1)
| eval total_size_mb = round(total_size_bytes / 1048576, 1)
`, `index=email sourcetype IN ("o365:graph:messagetrace", "o365:reporting:messagetrace")
src_user="jsmith@company.com"
| eval is_external = if(match(recipient, "(?i)@company\\.com$"), 0, 1)
| stats count AS total_emails,
        sum(is_external) AS external_emails,
        sum(size) AS total_size_bytes,
        sum(eval(if(is_external=1, size, 0))) AS external_size_bytes
  by src_user
| eval external_pct = round(external_emails / total_emails * 100, 1)
| eval total_size_mb = round(total_size_bytes / 1048576, 1)
| eval external_size_mb = round(external_size_bytes / 1048576, 1)
`],
  ],
  // The code of mitreattack-python: "groups" isn't a type it knows
  "profiling-threat-actor-groups": ["corrected the type name for a threat group in the Python sample",
    [`mitre.get_object_by_attack_id("G0016", "groups")`, `mitre.get_object_by_attack_id("G0016", "intrusion-set")`],
  ],
  "performing-cloud-forensics-investigation": ["updated the new name of Cado Response",
    ["| CADO Response |", "| Darktrace / Forensic Acquisition & Investigation (formerly Cado Response) |"],
  ],
  // StrangeBee's page on TheHive licenses
  "automating-ioc-enrichment": [HIVE,
    ["- **TheHive + Cortex**: Open-source IR/enrichment platform with observable enrichment via Cortex analyzers", `- **TheHive + Cortex**: Incident response platform with observable enrichment via Cortex analyzers. Cortex is open source, but ${HIVE_PLANS}`],
  ],
  "building-incident-response-dashboard": [HIVE,
    ["- **TheHive**: Open-source incident response platform with built-in case tracking and metrics dashboards", "- **TheHive**: Incident response platform with built-in case tracking and metrics dashboards (no longer open source: paid plans, and a free Community edition for non-commercial use)"],
  ],
  "implementing-ticketing-system-for-incidents": [HIVE,
    ["- **TheHive**: Open-source security incident response platform with case management and Cortex integration", "- **TheHive**: Security incident response platform with case management and Cortex integration (no longer open source: paid plans, and a free Community edition for non-commercial use)"],
  ],
  "building-threat-intelligence-platform": [HIVE + "; and corrected the Docker Compose file, where the MinIO image is gone (a copy by another publisher takes its place), two ports were used twice, and OpenCTI had the wrong key for its storage",
    ["integrating open-source CTI tools (MISP, OpenCTI, TheHive, Cortex) into", "integrating open-source CTI tools (MISP, OpenCTI, Cortex) and TheHive into"],
    ["using open-source tools (MISP, OpenCTI, TheHive, Cortex), configuring", "using open-source tools (MISP, OpenCTI, Cortex) and TheHive, configuring"],
    ["## When to Use\n", `TheHive is no longer open source: it has paid plans, and a free Community edition for non-commercial use. Without a license, it becomes read-only after a 14-day trial.\n\n## When to Use\n`],
    ["- [TheHive Project](https://thehive-project.org/)", "- [TheHive Documentation](https://docs.strangebee.com/thehive/overview/)"],
    // OpenCTI's own Compose file uses pgsty/silo: https://github.com/OpenCTI-Platform/docker/blob/master/docker-compose.yml
    // TheHive and Cortex use ports 9000 and 9001 on the host
    ["```yaml\nversion: '3.8'\nservices:\n  # --- Storage Layer ---\n", "```yaml\n# For a first try on your own computer. For real use, change every password, turn on security\n# in Elasticsearch and don't open the storage ports to your network\nservices:\n  # --- Storage Layer ---\n"],
    [`    image: minio/minio
    command: server /data --console-address ":9001"
    ports:
      - "9000:9000"
      - "9001:9001"
`, `    # MinIO's own image is no longer on Docker Hub. This is a maintained copy by another publisher, PGSTY.
    # OpenCTI's own Compose file uses it too
    image: pgsty/silo:RELEASE.2026-12-26T00-00-00Z
    command: server /data
    environment:
      - MINIO_ROOT_USER=opencti
      - MINIO_ROOT_PASSWORD=change-this-password
`],
    ["      - APP__ADMIN__TOKEN=tip-opencti-token-uuid\n", "      - APP__ADMIN__TOKEN=REPLACE-WITH-A-UUID  # for example from uuidgen\n"],
    ["      - MINIO__ENDPOINT=minio\n", "      - MINIO__ENDPOINT=minio\n      - MINIO__ACCESS_KEY=opencti\n      - MINIO__SECRET_KEY=change-this-password\n"],
  ],
  // SigmaHQ's own rules and its tag list, and ATT&CK 20.2, which pySigma checks the tags against
  "conducting-post-incident-lessons-learned": [TAGS, ["attack.credential_access", "attack.credential-access"]],
  "detecting-dcsync-attack-in-active-directory": [TAGS, ["attack.credential_access", "attack.credential-access"]],
  "detecting-lateral-movement-in-network": [TAGS], // The change itself is in local.mjs, which rewrites the whole rule
  "detecting-living-off-the-land-attacks": [`${TAGS}, and its date`,
    ["attack.defense_evasion", "attack.stealth"],
    ["attack.command_and_control", "attack.command-and-control"],
    ["date: 2026/01/20", "date: 2026-01-20"],
    ["using `sigmac` or `sigma-cli`", "using `sigma-cli`"],
  ],
  "detecting-ntlm-relay-with-event-correlation": [TAGS, all("attack.credential_access", "attack.credential-access")],
  "detecting-t1003-credential-dumping-with-edr": [TAGS, ["attack.credential_access", "attack.credential-access"]],
  "detecting-t1055-process-injection-with-sysmon": [TAGS, ["attack.defense_evasion", "attack.stealth"]],
  "detecting-t1548-abuse-elevation-control-mechanism": [TAGS, ["attack.privilege_escalation", "attack.privilege-escalation"]],
  "exploiting-kerberoasting-with-impacket": [TAGS, ["attack.credential_access", "attack.credential-access"]],
  "exploiting-zerologon-vulnerability-cve-2020-1472": [TAGS, ["attack.privilege_escalation", "attack.privilege-escalation"]],
  "hunting-for-beaconing-with-frequency-analysis": [TAGS, ["attack.command_and_control", "attack.command-and-control"]],
  "hunting-for-dcom-lateral-movement": [TAGS, all("attack.lateral_movement", "attack.lateral-movement")],
  "hunting-for-lolbins-execution-in-endpoint-logs": [TAGS, ["attack.defense_evasion", "attack.stealth"]],
  "operationalizing-misp-threat-feeds": [TAGS, ["attack.command_and_control", "attack.command-and-control"]],

  // GitHub workflows.
  // tfsec-action's entrypoint.sh adds --soft-fail for any value. Conftest was tested with this guide's policies: 2 failures, exit code 1
  "auditing-terraform-infrastructure-for-security": [`corrected the GitHub workflow, where the tfsec step could never fail, the results of a failed Checkov scan weren't uploaded, and Conftest wasn't installed; the number of the Checkov check for public buckets; and ${OLD_ACTIONS}`,
    ["CKV_AWS_18:Public bucket for static website", "CKV_AWS_20:Public bucket for static website"],
    CHECKOUT,
    ["hashicorp/setup-terraform@v3", "hashicorp/setup-terraform@v4"],
    ["  security-scan:\n    runs-on: ubuntu-latest\n", `  security-scan:\n    runs-on: ubuntu-latest\n${RESULTS}`],
    ["      - name: Terraform Init & Plan\n", "      # The plan reads your cloud account, so add your provider's sign-in step here\n\n      - name: Terraform Init & Plan\n"],
    ["bridgecrewio/checkov-action@master", "bridgecrewio/checkov-action@v12"],
    ["          output_format: sarif\n          output_file_path: checkov.sarif\n", "          output_format: cli,sarif\n          output_file_path: console,checkov.sarif\n"],
    ["        uses: aquasecurity/tfsec-action@v1.0.0\n        with:\n          working_directory: terraform/\n          soft_fail: false\n", `        uses: aquasecurity/tfsec-action@v1.0.3\n        with:\n          working_directory: terraform/\n${NO_TFSEC_SOFT_FAIL}`],
    ["      - name: Upload SARIF\n        uses: github/codeql-action/upload-sarif@v2\n", "      - name: Upload SARIF\n        if: always()\n        uses: github/codeql-action/upload-sarif@v4\n"],
    ["      - name: OPA Policy Check\n", `      - name: Install Conftest
        run: |
          curl -fsSLO https://github.com/open-policy-agent/conftest/releases/download/v0.71.1/conftest_0.71.1_Linux_x86_64.tar.gz
          echo "c3f6b2a753bd56e377a1e51a95ae3e057f926f2e9139f7d5b5dfbbaf810f7985  conftest_0.71.1_Linux_x86_64.tar.gz" | sha256sum -c -
          sudo tar -xzf conftest_0.71.1_Linux_x86_64.tar.gz -C /usr/local/bin/ conftest

      - name: OPA Policy Check
`],
  ],
  // DefectDojo's auto_create_context.py: a new product needs a product type
  "building-vulnerability-dashboard-with-defectdojo": [`corrected the upload in the GitHub workflow, which couldn't create a new product and hid the error; and ${OLD_ACTIONS}`,
    CHECKOUT,
    ["          curl -X POST \"${{ secrets.DD_URL }}/api/v2/reimport-scan/\" \\\n", "          curl --fail-with-body -X POST \"${{ secrets.DD_URL }}/api/v2/reimport-scan/\" \\\n"],
    ["            -F \"product_name=${{ github.event.repository.name }}\" \\\n", "            -F \"product_type_name=Web Applications\" \\\n            -F \"product_name=${{ github.event.repository.name }}\" \\\n"],
  ],
  // Promptfoo 0.128.0 needs Node.js ^22.22.2, ^24.15 or 26 and later. https://www.promptfoo.dev/docs/usage/command-line/
  "continuous-llm-red-teaming-with-promptfoo": [`corrected the command that saves the results, the one that repeats the failed tests, and the Node.js version; and ${OLD_ACTIONS}`,
    ["- Node.js 18+ (Promptfoo is distributed via npm)", "- Node.js 24.15 or later (Promptfoo is distributed via npm)"],
    CHECKOUT,
    ["      - uses: actions/setup-node@v4\n        with: { node-version: '20' }\n", "      - uses: actions/setup-node@v7\n        with: { node-version: '24' }\n"],
    ["        run: promptfoo redteam report --output results.json\n", "        run: promptfoo export eval latest --output results.json\n"],
    ARTIFACT,
    ["promptfoo redteam run --filter-failing results.json\n", "promptfoo redteam eval --filter-failing results.json\n"],
  ],
  "detecting-aws-credential-exposure-with-trufflehog": [OLD_ACTIONS,
    CHECKOUT,
  ],
  "detecting-dependency-confusion": [OLD_ACTIONS,
    CHECKOUT,
    ["      - uses: actions/setup-go@v5\n        with: { go-version: '1.22' }\n", "      - uses: actions/setup-go@v7\n        with: { go-version: 'stable' }\n"],
  ],
  // Without fetch-depth: 0, origin/main doesn't exist there. git fails, but the step goes on with an empty list
  "detecting-typosquatting-packages": [`corrected the GitHub workflow, which never loaded the branch it compares with, so it saw no new packages; and ${OLD_ACTIONS}`,
    ["      - uses: actions/checkout@v4\n", "      - uses: actions/checkout@v7\n        with:\n          fetch-depth: 0  # Also loads the branch to compare with\n"],
  ],
  // Tested with Dredd 14.1.0 and Node.js 24. The project's repository is archived
  "implementing-api-schema-validation-security": [`corrected the contract tests in the GitHub workflow, which never started the API; and ${OLD_ACTIONS}`,
    CHECKOUT,
    ["          npm install -g dredd\n          dredd openapi.yaml http://localhost:3000 --hookfiles=./test/hooks.js\n", `          # Dredd starts the API with the --server command and stops it afterwards.
          # It still works, but nobody develops it any more, so plan for a replacement
          npm ci
          npm install -g dredd
          dredd openapi.yaml http://localhost:3000 --hookfiles=./test/hooks.js --server "npm start"
`],
  ],
  // 42Crunch's documentation on Scan v2, GitHub Actions, Jenkins and API Firewall, read on December 26, 2026. Not run, because it needs an account.
  // The npm name @42crunch/cicd-cli was free until a security company reserved it on December 13, 2026
  "implementing-api-security-testing-with-42crunch": [`removed a command-line tool from npm that isn't from 42Crunch, and scan and protection settings that 42Crunch doesn't have, and put the documented steps in their place; and ${OLD_ACTIONS}`,
    ["- Node.js or Python environment for CLI tooling\n", "- Docker, for scans on your own computer or build server\n"],
    [r`**Scan v2 Configuration:**

` + "```yaml" + r`
# 42c-conf.yaml
version: "2.0"
scan:
  target:
    url: https://api.example.com/v1
  authentication:
    - type: bearer
      token: "$` + r`{API_TOKEN}"
      in: header
      name: Authorization
  settings:
    maxScanTime: 3600
    requestsPerSecond: 10
    followRedirects: false
  tests:
    owasp:
      - bola
      - bfla
      - injection
      - ssrf
      - massAssignment
      - excessiveDataExposure
` + "```" + r`

**Running Conformance Scan via CLI:**

` + "```bash" + r`
# Install the 42Crunch CLI
npm install -g @42crunch/cicd-cli

# Run conformance scan
42crunch-cli scan \
  --api-definition ./openapi.yaml \
  --target-url https://api.example.com/v1 \
  --token $CRUNCH_TOKEN \
  --min-score 70 \
  --report-format sarif \
  --output scan-report.sarif
` + "```\n", r`Scan only test systems that you run yourself. The scan sends many wrong and unusual requests, and some can change data.

**Create a scan configuration:**

1. Open your API in 42Crunch Platform and click **API Scan > Add configuration > Version 2**.
2. Enter the address of the API and how to sign in to it, and click **Create scan configuration**.
3. Save the scan token you get. It tells the scan which API to test and how, so treat it like a password.
4. The **Environment** tab lists the variables for the API's own sign-in details. In the example below that's ` + "`SCAN42C_SECURITY_ACCESS_TOKEN`" + r`.

**Running the scan with Docker:**

` + "```bash" + r`
docker run --rm \
  -e SCAN_TOKEN="$SCAN_TOKEN" \
  -e PLATFORM_SERVICE=services.us.42crunch.cloud:8001 \
  -e SCAN42C_SECURITY_ACCESS_TOKEN="$API_TOKEN" \
  42crunch/scand-agent:v2
` + "```" + r`

The report appears under **API Scan** in 42Crunch Platform. If your company has its own platform address, use that instead of ` + "`us.42crunch.cloud`" + r`.

An earlier version of this guide installed ` + "`@42crunch/cicd-cli`" + r` from npm. That package isn't from 42Crunch, so don't install it, and remove it if you have it.
`],
    CHECKOUT,
    ["  api-security:\n    runs-on: ubuntu-latest\n", `  api-security:\n    runs-on: ubuntu-latest\n${RESULTS}`],
    ["42Crunch/api-security-audit-action@v3", "42Crunch/api-security-audit-action@v4"],
    ["          collection-name: \"my-api-collection\"\n", "          default-collection-name: \"my-api-collection\"\n"],
    [`        uses: 42Crunch/api-conformance-scan@v1
        with:
          api-token: \${{ secrets.CRUNCH_API_TOKEN }}
          target-url: \${{ secrets.STAGING_API_URL }}
          scan-config: ./42c-conf.yaml
`, `        env:
          SCAN_TOKEN: \${{ secrets.CRUNCH_SCAN_TOKEN }}
          API_TOKEN: \${{ secrets.STAGING_API_TOKEN }}
        run: |
          docker run --rm \\
            -e SCAN_TOKEN="$SCAN_TOKEN" \\
            -e PLATFORM_SERVICE=services.us.42crunch.cloud:8001 \\
            -e SCAN42C_SECURITY_ACCESS_TOKEN="$API_TOKEN" \\
            42crunch/scand-agent:v2
`],
    ["**Jenkins Pipeline Integration:**\n", "**Jenkins Pipeline Integration:**\n\nInstall the plugin **REST API Static Security Testing** and save your API token in Jenkins as the kind **42Crunch API Token**. The ID below is the one you give it there.\n"],
    [`        stage('API Security Audit') {
            steps {
                script {
                    def auditResult = sh(
                        script: '''
                            42crunch-cli audit \\
                              --api-definition openapi.yaml \\
                              --token \${CRUNCH_TOKEN} \\
                              --min-score 75 \\
                              --report-format json \\
                              --output audit-report.json
                        ''',
                        returnStatus: true
                    )
                    if (auditResult != 0) {
                        error("API Security Audit failed - score below threshold")
                    }
                }
            }
        }
        stage('Conformance Scan') {
            when { branch 'main' }
            steps {
                sh '''
                    42crunch-cli scan \\
                      --api-definition openapi.yaml \\
                      --target-url \${STAGING_URL} \\
                      --token \${CRUNCH_TOKEN} \\
                      --scan-config 42c-conf.yaml
                '''
            }
        }
    }
    post {
        always {
            archiveArtifacts artifacts: '*-report.*'
            publishHTML([
                reportDir: '.',
                reportFiles: 'audit-report.html',
                reportName: 'API Security Report'
            ])
        }
    }
}
`, `        stage('Audit and scan APIs') {
            steps {
                // Uploads the API definitions in the repository and fails below this score
                audit credentialsId: '42crunch-token-id', minScore: 75
                // Runs the scan configuration that's set as the reference for each API
                installCli logLevel: 'INFO'
                scan credentialsId: '42crunch-token-id'
            }
        }
    }
}
`],
    ["API Protect deploys as a micro-gateway in front of API endpoints to enforce the OpenAPI contract at runtime:\n\n```yaml\n# api-protect-config.yaml\n" + `apiVersion: v1
kind: ConfigMap
metadata:
  name: api-protect-config
data:
  protection-config.json: |
    {
      "apiDefinition": "/config/openapi.yaml",
      "enforcement": {
        "validateRequests": true,
        "validateResponses": true,
        "blockOnFailure": true,
        "logLevel": "warn"
      },
      "rateLimit": {
        "enabled": true,
        "requestsPerMinute": 100,
        "burstSize": 20
      },
      "allowlist": {
        "contentTypes": ["application/json"],
        "methods": ["GET", "POST", "PUT", "DELETE"]
      }
    }
` + "```\n", `42Crunch's API Firewall is a container that stands in front of the API. It blocks requests and answers that don't match the OpenAPI definition:

1. In 42Crunch Platform, click **Protect**, choose the API and click **Configure protection**. The definition should score at least 70 points in the audit first.
2. Save the protection token you get, for example as a Kubernetes secret. The firewall loads its rules with it.
3. Start the firewall with one of [42Crunch's guides](https://docs.42crunch.com/latest/content/tasks/protect_apis.htm) for Kubernetes, Azure, Google Cloud or Amazon ECS, and set these variables:

| Variable | Meaning |
|----------|---------|
| \`PROTECTION_TOKEN\` | The token from step 2 |
| \`LISTEN_PORT\` | The port where the firewall accepts requests |
| \`SERVER_NAME\` | The host name of the API |
| \`LISTEN_SSL_CERT\`, \`LISTEN_SSL_KEY\` | The TLS certificate and key files |
| \`TARGET_URL\` | The address of the real API behind the firewall |

4. Make sure that nobody can reach the API except through the firewall.
`],
  ],
  "implementing-aqua-security-for-container-scanning": [`${LIMITED}; and ${OLD_ACTIONS}`,
    CHECKOUT, SARIF, trivy("master"),
    ["  scan:\n    runs-on: ubuntu-latest\n    steps:\n", `  scan:\n    runs-on: ubuntu-latest\n${RESULTS}    steps:\n`],
    ["          severity: 'CRITICAL,HIGH'\n          exit-code: '1'\n", `          severity: 'CRITICAL,HIGH'\n          ${LIMIT}          exit-code: '1'\n`],
  ],
  "implementing-code-signing-for-artifacts": [OLD_ACTIONS,
    CHECKOUT,
    ["softprops/action-gh-release@v2", "softprops/action-gh-release@v3"],
  ],
  // The ZAP actions only fail when fail_action is on, and then warnings count too, unless ZAP gets -I
  "implementing-devsecops-security-scanning": [`corrected the ZAP scan, which never stopped the pipeline, and a Trivy version that doesn't exist; and ${OLD_ACTIONS}`,
    CHECKOUT, ARTIFACT, trivy("0.28.0"),
    ["        uses: gitleaks/gitleaks-action@v2\n        env:\n          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}\n", "        uses: gitleaks/gitleaks-action@v3\n        env:\n          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}\n          GITLEAKS_LICENSE: ${{ secrets.GITLEAKS_LICENSE }}  # Only needed when an organization owns the repository\n"],
    ["zaproxy/action-baseline@v0.14.0", "zaproxy/action-baseline@v0.15.0"],
    ["          cmd_options: '-a -j'\n", "          cmd_options: '-a -j -I'  # -I: only the FAIL rules below stop the pipeline, not every warning\n          fail_action: true\n"],
    ["zaproxy/action-full-scan@v0.12.0", "zaproxy/action-full-scan@v0.13.0"],
  ],
  // The list is separated by commas, and the part after the colon is a folder in the pack: https://docs.github.com/en/code-security/reference/code-scanning/workflow-configuration-options
  "implementing-github-advanced-security-for-code-scanning": [`corrected the list of query packs, which CodeQL couldn't read; and ${OLD_ACTIONS}`,
    CHECKOUT, SARIF,
    all("github/codeql-action/init@v3", "github/codeql-action/init@v4"),
    ["github/codeql-action/autobuild@v3", "github/codeql-action/autobuild@v4"],
    ["github/codeql-action/analyze@v3", "github/codeql-action/analyze@v4"],
    ["    packs: |\n      my-org/java-custom-queries@1.0.0\n      codeql/java-queries:cwe/cwe-089\n", "    # Separate the packs with commas. After the colon comes a folder in the pack\n    packs: my-org/java-custom-queries@1.0.0,codeql/java-queries:Security/CWE/CWE-089\n"],
  ],
  "implementing-image-provenance-verification-with-cosign": [`added the missing installation of syft to the GitHub workflow; and ${OLD_ACTIONS}`,
    CHECKOUT,
    ["      - uses: sigstore/cosign-installer@v3\n", "      - uses: sigstore/cosign-installer@v3\n\n      - uses: anchore/sbom-action/download-syft@v0  # Installs syft for the SBOM step\n"],
    ["docker/login-action@v3", "docker/login-action@v4"],
    ["docker/build-push-action@v5", "docker/build-push-action@v7"],
  ],
  "implementing-infrastructure-as-code-security-scanning": [`corrected the numbers of the Checkov checks, because the example settings turned off the check for public S3 buckets; the tfsec job in the GitHub workflow, which could never fail and saved no results; and ${OLD_ACTIONS}`,
    // Checkov's own list: https://www.checkov.io/5.Policy%20Index/terraform.html
    ["--skip-check CKV_AWS_145,CKV2_AWS_6\n", "--skip-check CKV_AWS_145,CKV_AWS_18\n"],
    ["  - CKV2_AWS_6     # S3 bucket request logging (handled at CloudTrail level)\n", "  - CKV_AWS_18     # S3 access logging (handled at CloudTrail level)\n"],
    ["(e.g., CKV_AWS_18 for S3 public access)", "(e.g., CKV_AWS_20 for S3 buckets that everyone can read)"],
    ["2. Enforce CKV_AWS_18 (no public read ACL), CKV_AWS_19 (encryption), CKV_AWS_20 (no public access block disabled)\n3. Create a custom policy requiring the `aws_s3_bucket_public_access_block` resource for every S3 bucket\n", "2. Enforce CKV_AWS_20 (no public read ACL), CKV_AWS_57 (no public write ACL) and CKV_AWS_19 (encryption)\n3. Keep CKV2_AWS_6 on, which requires the `aws_s3_bucket_public_access_block` resource for every S3 bucket\n"],
    ["  CKV_AWS_18  [HIGH]   S3 Bucket has public read ACL\n", "  CKV_AWS_20  [HIGH]   S3 Bucket has public read ACL\n"],
    ["  CKV_AWS_24  [HIGH]   CloudWatch log group not encrypted\n", "  CKV_AWS_158 [HIGH]   CloudWatch log group not encrypted\n"],
    CHECKOUT, SARIF,
    ["    name: Checkov IaC Scan\n    runs-on: ubuntu-latest\n", `    name: Checkov IaC Scan\n    runs-on: ubuntu-latest\n${RESULTS}`],
    ["    name: tfsec Scan\n    runs-on: ubuntu-latest\n", `    name: tfsec Scan\n    runs-on: ubuntu-latest\n${RESULTS}`],
    ["          working_directory: terraform/\n          sarif_file: tfsec.sarif\n          soft_fail: false\n", `          working_directory: terraform/\n          format: sarif\n          additional_args: --out tfsec.sarif\n${NO_TFSEC_SOFT_FAIL}`],
    ["4. Set `soft_fail: false` to block PR merges when S3 security checks fail", "4. Set `soft_fail: false` for Checkov, and leave it out for tfsec, to block PR merges when S3 security checks fail"],
  ],
  // Tested with Conftest 0.50.0 and 0.71.1. Without globstar, bash reads k8s/**/*.yaml as k8s/*/*.yaml
  "implementing-policy-as-code-with-open-policy-agent": [`corrected the Conftest command in the GitHub workflow, which only checked files exactly one folder below k8s; and ${OLD_ACTIONS}`,
    CHECKOUT,
    ["        run: conftest test k8s/**/*.yaml --policy", "        run: conftest test k8s/ --policy"],
  ],
  // https://github.com/gitleaks/gitleaks-action
  "implementing-secret-scanning-with-gitleaks": [`corrected the GitHub workflow: who needs a license, missing permissions, and an upload that failed when there was no report; and ${OLD_ACTIONS}`,
    CHECKOUT,
    ["    name: Gitleaks Secret Scan\n    runs-on: ubuntu-latest\n", "    name: Gitleaks Secret Scan\n    runs-on: ubuntu-latest\n    permissions:\n      contents: read\n      pull-requests: write  # To comment on pull requests\n      security-events: write  # To upload the report\n"],
    ["        uses: gitleaks/gitleaks-action@v2\n", "        uses: gitleaks/gitleaks-action@v3\n"],
    ["  # Required for gitleaks-action v2\n", "  # Only needed when an organization owns the repository\n"],
    ["      # Alternative: Run Gitleaks directly\n", "      # Alternative: Run Gitleaks directly. Use the step above or the steps below, not both\n"],
    ["        if: always()\n        uses: github/codeql-action/upload-sarif@v3\n", "        if: always() && hashFiles('gitleaks.sarif') != ''\n        uses: github/codeql-action/upload-sarif@v4\n"],
  ],
  "implementing-semgrep-for-custom-sast-rules": [OLD_ACTIONS,
    CHECKOUT, SARIF,
    ["  semgrep:\n    runs-on: ubuntu-latest\n", `  semgrep:\n    runs-on: ubuntu-latest\n${RESULTS}`],
  ],
  "integrating-dast-with-owasp-zap-in-pipeline": [`corrected the ZAP scans in the GitHub workflow, which never stopped the pipeline, the address of the test application, and a version that doesn't exist; and ${OLD_ACTIONS}`,
    CHECKOUT, ARTIFACT,
    ["zaproxy/action-baseline@v0.12.0", "zaproxy/action-baseline@v0.15.0"],
    ["          target: 'http://webapp:8080'\n", "          target: 'http://localhost:8080'\n"],
    ["          cmd_options: '-a -j'\n          allow_issue_writing: false\n", "          cmd_options: '-a -j -I'  # -I: only the FAIL rules stop the pipeline, not every warning\n          fail_action: true\n          allow_issue_writing: false\n"],
    ["zaproxy/action-full-scan@v0.12.0", "zaproxy/action-full-scan@v0.13.0"],
    ["          cmd_options: '-a -j -T 60'\n", "          cmd_options: '-a -j -I -T 60'\n          fail_action: true\n"],
    ["zaproxy/action-api-scan@v0.12.0", "zaproxy/action-api-scan@v0.10.0"],
    ["          rules_file_name: '.zap/api-rules.tsv'\n          cmd_options: '-a -j'\n", "          rules_file_name: '.zap/api-rules.tsv'\n          cmd_options: '-a -I'\n          fail_action: true\n"],
  ],
  // Tested with Semgrep 1.189.0: "semgrep ci" has no --error, and doesn't take --config together with a token
  "integrating-sast-into-github-actions-pipeline": [`corrected the Semgrep command, which stopped with an error before it scanned anything; and ${OLD_ACTIONS}`,
    CHECKOUT, SARIF,
    ["github/codeql-action/init@v3", "github/codeql-action/init@v4"],
    ["github/codeql-action/autobuild@v3", "github/codeql-action/autobuild@v4"],
    ["github/codeql-action/analyze@v3", "github/codeql-action/analyze@v4"],
    ["          semgrep ci \\\n", "          semgrep scan \\\n"],
    ["            --severity ERROR \\\n            --error\n        env:\n          SEMGREP_APP_TOKEN: ${{ secrets.SEMGREP_APP_TOKEN }}\n", "            --severity ERROR \\\n            --error \\\n            .\n"],
  ],
  "performing-api-security-testing-with-postman": [`${OLD_ACTIONS}, and Node.js 20 itself, which no longer gets updates`,
    CHECKOUT, ARTIFACT,
    ["      - uses: actions/setup-node@v4\n        with:\n          node-version: '20'\n", "      - uses: actions/setup-node@v7\n        with:\n          node-version: '24'\n"],
  ],
  // kube-bench's job.yaml has no expiry, so the finished job stays and "apply" changes nothing
  "performing-kubernetes-cis-benchmark-with-kube-bench": [`corrected the GitHub workflow, which had no sign-in to the cluster and would have shown the first week's results every week; and ${OLD_ACTIONS}`,
    ARTIFACT,
    ["        uses: azure/setup-kubectl@v3\n", "        uses: azure/setup-kubectl@v5\n\n      # Add your provider's sign-in step here, so that kubectl can reach the cluster\n"],
    ["          kubectl apply -f https://raw.githubusercontent.com/aquasecurity/kube-bench/v0.17.0/job.yaml\n", "          # Remove the last job first, or you see its old results again\n          kubectl delete job kube-bench --ignore-not-found\n          kubectl apply -f https://raw.githubusercontent.com/aquasecurity/kube-bench/v0.17.0/job.yaml\n"],
  ],
  "performing-sca-dependency-scanning-with-snyk": [`corrected the last step of the GitHub workflow, which was called "Upload SARIF" but uploaded nothing; and ${OLD_ACTIONS}, and Node.js 20 itself, which no longer gets updates`,
    CHECKOUT,
    ["        uses: actions/setup-node@v4\n        with:\n          node-version: '20'\n", "        uses: actions/setup-node@v7\n        with:\n          node-version: '24'\n"],
    ["      - name: Upload SARIF\n        if: always()\n        run: |\n          npx snyk-to-html -i snyk-results.json -o snyk-report.html\n", "      - name: Make a readable report\n        if: always()\n        run: |\n          npx snyk-to-html -i snyk-results.json -o snyk-report.html\n\n      - name: Save the report\n        if: always()\n        uses: actions/upload-artifact@v7\n        with:\n          name: snyk-report\n          path: snyk-report.html\n"],
  ],
  "scanning-container-images-with-grype": [`corrected the GitHub steps, which didn't upload the results when Grype found something; and ${OLD_ACTIONS}`,
    ["anchore/scan-action@v4", "anchore/scan-action@v7"],
    ["- name: Upload SARIF\n  uses: github/codeql-action/upload-sarif@v3\n", "# The job needs the permission security-events: write for this step\n- name: Upload SARIF\n  if: always()\n  uses: github/codeql-action/upload-sarif@v4\n"],
  ],
  "scanning-containers-with-trivy-in-cicd": [`${LIMITED}, and a Trivy version that doesn't exist; and ${OLD_ACTIONS}`,
    CHECKOUT, SARIF, trivy("0.28.0"), trivy("0.28.0", "  "),
    ["          severity: 'CRITICAL,HIGH'\n          exit-code: '1'\n          ignore-unfixed: true\n", `          severity: 'CRITICAL,HIGH'\n          ${LIMIT}          exit-code: '1'\n          ignore-unfixed: true\n`],
    ["# GitHub Actions with database caching\n", "# GitHub Actions with database caching. The Trivy action also does this by itself\n"],
    ["actions/cache@v4", "actions/cache@v6"],
  ],
  "scanning-docker-images-with-trivy": [`${LIMITED}, and the name of Trivy's image on Docker Hub; and ${OLD_ACTIONS}`,
    all("aquasecurity/trivy:latest", "aquasec/trivy:0.77.0"),
    CHECKOUT, SARIF, trivy("master"),
    ["  scan:\n    runs-on: ubuntu-latest\n    steps:\n", `  scan:\n    runs-on: ubuntu-latest\n${RESULTS}    steps:\n`],
    ["          severity: CRITICAL,HIGH\n          exit-code: 1\n", `          severity: CRITICAL,HIGH\n          ${LIMIT}          exit-code: 1\n`],
  ],
  "scanning-iac-and-images-with-trivy": [LIMITED,
    ["    severity: 'HIGH,CRITICAL'\n    ignore-unfixed: true\n    exit-code: '1'\n", `    severity: 'HIGH,CRITICAL'\n    ${LIMIT}    ignore-unfixed: true\n    exit-code: '1'\n`],
  ],
  "scanning-kubernetes-manifests-with-kubesec": [OLD_ACTIONS,
    CHECKOUT,
  ],
  "securing-container-registry-images": [`added what the GitHub workflow lacked: the sign-in to AWS, the installation of syft and Cosign, and the signing key; and ${OLD_ACTIONS}`,
    CHECKOUT, trivy("master"),
    ["  build-scan-sign:\n    runs-on: ubuntu-latest\n    steps:\n", `  build-scan-sign:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write  # To sign in to AWS without a stored key
    env:
      ECR_REGISTRY: 123456789012.dkr.ecr.us-east-1.amazonaws.com
    steps:
`],
    ["      - name: Generate SBOM\n        run: syft", "      - name: Install syft\n        uses: anchore/sbom-action/download-syft@v0\n\n      - name: Generate SBOM\n        run: syft"],
    ["      - name: Push to ECR\n", `      - name: Sign in to AWS
        uses: aws-actions/configure-aws-credentials@v6
        with:
          role-to-assume: arn:aws:iam::123456789012:role/github-image-push  # A role that trusts only this repository
          aws-region: us-east-1

      - name: Push to ECR
`],
    ["      - name: Sign image with Cosign\n        run: |\n          cosign sign --key env://COSIGN_PRIVATE_KEY \\\n", `      - name: Install Cosign
        uses: sigstore/cosign-installer@v3

      - name: Sign image with Cosign
        env:
          COSIGN_PRIVATE_KEY: \${{ secrets.COSIGN_PRIVATE_KEY }}
          COSIGN_PASSWORD: \${{ secrets.COSIGN_PASSWORD }}
        run: |
          cosign sign --yes --key env://COSIGN_PRIVATE_KEY \\
`],
    ["      - name: Attach SBOM\n        run: |\n          cosign attest --yes --type spdxjson --predicate sbom.json --key env://COSIGN_PRIVATE_KEY \\\n", `      - name: Attach SBOM
        env:
          COSIGN_PRIVATE_KEY: \${{ secrets.COSIGN_PRIVATE_KEY }}
          COSIGN_PASSWORD: \${{ secrets.COSIGN_PASSWORD }}
        run: |
          cosign attest --yes --type spdxjson --predicate sbom.json --key env://COSIGN_PRIVATE_KEY \\
`],
  ],
  "securing-helm-chart-deployments": [`corrected the Trivy step in the GitHub workflow, which could never fail; and ${OLD_ACTIONS}`,
    CHECKOUT, trivy("master"),
    ["          scan-type: config\n          scan-ref: rendered.yaml\n", "          scan-type: config\n          scan-ref: rendered.yaml\n          severity: CRITICAL,HIGH\n          exit-code: '1'\n"],
    ["bridgecrewio/checkov-action@master", "bridgecrewio/checkov-action@v12"],
  ],
  "securing-serverless-functions": [OLD_ACTIONS,
    CHECKOUT,
  ],
  // Tested with AFL++ 4.09c on Ubuntu 24.04: https://aflplus.plus/docs/fuzzing_in_depth/
  "implementing-fuzz-testing-in-cicd-with-aflplusplus": [`corrected the name of the package, a fuzzing step that hid a failed start, a nightly run that never ended, and the steps that clean up the corpus; and ${OLD_ACTIONS}`,
    ["(`apt install aflplusplus` or built from source)", "(`apt install afl++` or built from source)"],
    CHECKOUT,
    ["          sudo apt-get install -y aflplusplus\n", "          sudo apt-get install -y afl++\n"],
    ["actions/cache@v4", "actions/cache@v6"],
    ["          mkdir -p findings/\n          timeout 7200 afl-fuzz \\\n            -S ci_fuzzer \\\n", `          # AFL++ doesn't start while crashes are sent to another program, as Ubuntu does
          echo core | sudo tee /proc/sys/kernel/core_pattern
          mkdir -p findings/
          # -V ends the run after 90 minutes, before the job's limit of 120
          afl-fuzz \\
            -V 5400 \\
            -S ci_fuzzer \\
`],
    ["            -- ./fuzz_harness @@ || true\n", "            -- ./fuzz_harness @@\n"],
    ["          afl-cmin -i findings/ci_fuzzer/queue/ -o corpus/ -- ./fuzz_harness @@\n", "          # afl-cmin needs an empty folder for its results\n          afl-cmin -i findings/ci_fuzzer/queue/ -o corpus-new/ -- ./fuzz_harness @@\n          rm -rf corpus && mv corpus-new corpus\n"],
    ["# Launch multiple secondary instances for better coverage\n", "# Launch multiple secondary instances for better coverage. Each one stops after 4 hours (-V)\n"],
    ["    afl-fuzz -S fuzzer_$i \\\n      -i corpus/ \\\n", "    afl-fuzz -S fuzzer_$i -V 14400 \\\n      -i corpus/ \\\n"],
    ["# Merge and minimize corpus\nafl-cmin -i findings/*/queue/ -o corpus_merged/ -- ./fuzz_harness @@\n", `# Merge the corpus. The fuzzers use the same file names, so name each file after its content
mkdir -p corpus_all
for q in findings/*/queue; do
    for f in "$q"/id*; do cp "$f" "corpus_all/$(sha256sum < "$f" | cut -c1-16)"; done
done

# Minimize it
afl-cmin -i corpus_all/ -o corpus_merged/ -- ./fuzz_harness @@
`],
  ],

  // Names of packages and images that don't exist or belong to something else, found on PyPI and Docker Hub on December 26, 2026.
  // Prefetch: the places are from https://github.com/libyal/libscca/blob/main/documentation/Windows%20Prefetch%20File%20(PF)%20format.asciidoc
  "analyzing-prefetch-files-for-execution-history": ["removed a package from the Python script that has nothing to do with Windows and an import that stopped it on Windows 10 files; and corrected the run count, which was read from the wrong place on Windows 7 and on some Windows 10 files",
    ["POWERSHELL.EXE-A]B2C3D4.pf", "POWERSHELL.EXE-A1B2C3D4.pf"],
    ["```bash\npip install prefetch\n\npython3 << 'PYEOF'\n", "```bash\npython3 << 'PYEOF'\n"],
    ["        import lznt1  # or use DecompressBuffer\n", ""],
    ["    run_count = struct.unpack('<I', data[208:212])[0] if version >= 23 else struct.unpack('<I', data[144:148])[0]\n", `    # The run count is in a different place in each version. Newer Windows 10 files start their next section at 296
    next_section = struct.unpack('<I', data[84:88])[0]
    place = {17: 144, 23: 152}.get(version, 200 if next_section == 296 else 208)
    run_count = struct.unpack('<I', data[place:place + 4])[0]
`],
  ],
  "assessing-vector-and-embedding-weaknesses": ["corrected the name of Pinecone's Python package, which has changed",
    ["chromadb pinecone-client weaviate-client", "chromadb pinecone weaviate-client"],
  ],
  "implementing-microsegmentation-with-guardicore": ["corrected the agent's container image, which was a name on Docker Hub that nobody owns",
    ["        image: guardicore/agent:latest\n", "        image: registry.example.com/guardicore-agent:VERSION  # Use the image that Akamai gives you. There's none on Docker Hub\n"],
  ],
  // https://hub.docker.com/r/rapid7/insightvm_scan_engine
  "implementing-rapid7-insightvm-for-scanning": ["corrected the name and settings of the Scan Engine's container image",
    ["docker pull rapid7/insightvm-scan-engine\n", "docker pull rapid7/insightvm_scan_engine:latest\n"],
    [`  -e CONSOLE_HOST=<console-ip> \\
  -e CONSOLE_PORT=3780 \\
  -e ENGINE_NAME=DMZ-Scanner \\
  -e SHARED_SECRET=<pairing-secret> \\
  rapid7/insightvm-scan-engine
`, `  -e ACCEPT_FROM_ADDRESS=<console-ip> \\
  -e ACCEPT_FROM_SHARED_SECRET=<pairing-secret> \\
  rapid7/insightvm_scan_engine:latest
`],
  ],
  "performing-ai-driven-osint-correlation": ["replaced the install command for theHarvester, because the package of that name on PyPI is a first version from 2019",
    ["(https://github.com/laramies/theHarvester) installed (`pip install theHarvester`)", "(https://github.com/laramies/theHarvester) installed with [its own steps](https://github.com/laramies/theHarvester/wiki/Installation), not from PyPI, which has only a first version from 2019"],
  ],
  // Debian and Ubuntu have binwalk 2.4, which uses these options and folder names. Binwalk 3 names its folders differently
  "performing-firmware-malware-analysis": ["replaced the install command for binwalk, because the package of that name on PyPI is from 2015",
    ["(`pip install binwalk`)", "(`sudo apt install binwalk` on Debian and Ubuntu)"],
  ],

  // The Sigma project replaced sigmac with sigma-cli: https://github.com/SigmaHQ/legacy-sigmatools
  "detecting-living-off-the-land-with-lolbas": ["removed the old Sigma converter sigmac, which sigma-cli has replaced",
    ["(sigmac or sigma-cli)", "(sigma-cli)"],
  ],
  "performing-purple-team-atomic-testing": ["removed the old Sigma converter sigmac, which sigma-cli has replaced",
    ["convert with sigmac or pySigma to target SIEM platforms", "convert with sigma-cli to target SIEM platforms"],
  ],

  // https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md
  "performing-post-quantum-cryptography-migration": ["corrected the group name in the command for OpenSSL 3.0 to 3.4",
    all("-groups x25519_mlkem768", "-groups X25519MLKEM768"),
  ],
};

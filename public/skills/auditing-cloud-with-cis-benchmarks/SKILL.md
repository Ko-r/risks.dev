---
name: auditing-cloud-with-cis-benchmarks
description: Audit AWS, Azure, and GCP environments against the CIS Foundations Benchmarks by running automated scans with tools like Prowler and ScoutSuite, interpreting failed controls, and tracking remediation for continuous compliance. Use when conducting a cloud security audit, validating CIS benchmark compliance (CIS v5 AWS, v4 Azure, v4 GCP), or setting up continuous cloud compliance monitoring.
domain: cybersecurity
subdomain: cloud-security
tags:
- cis-benchmarks
- cloud-audit
- compliance-assessment
- prowler
- security-hardening
version: 1.0.0
author: mahipal
license: Apache-2.0
nist_csf:
- PR.IR-01
- ID.AM-08
- GV.SC-06
- DE.CM-01
mitre_attack:
- T1078.004
- T1530
- T1098.003
- T1685.002
- T1580
---

# Auditing Cloud with CIS Benchmarks

> **Note from risks.dev:** We changed this guide on December 26, 2026: corrected tool options that don't exist in current versions; removed MITRE ATLAS and NIST AI RMF IDs, because this guide isn't about AI; pointed to guides that exist here instead of ones that don't; corrected Prowler options that it rejects and result filters that found nothing; the root key check; an encryption loop that could replace stronger settings; a metric filter without an alarm; the Security Hub and Azure IDs; and control numbers that belong to older CIS versions.

## When to Use

- When performing initial security audits of cloud environments against industry-standard benchmarks
- When preparing for SOC 2, ISO 27001, or regulatory audits that reference CIS controls
- When establishing a measurable security baseline for new cloud accounts or subscriptions
- When tracking compliance improvement over time with periodic reassessment
- When evaluating the security posture of acquired or inherited cloud environments

**Do not use** for runtime threat detection (see detecting-cloud-threats-with-guardduty), for application-level security testing (see integrating-dast-with-owasp-zap-in-pipeline), or for compliance frameworks not based on CIS (refer to specific regulatory skill files).

## Prerequisites

- Read-only access to target cloud accounts (AWS SecurityAudit policy, Azure Reader role, GCP Viewer role)
- Prowler, ScoutSuite, or cloud-native CSPM tools installed and configured
- Understanding of CIS benchmark structure: sections, controls, profiles (Level 1 and Level 2)
- Remediation access for implementing fixes (separate from audit credentials)

## Workflow

### Step 1: Select Appropriate CIS Benchmark Version

Choose the correct benchmark version for each cloud provider. This guide uses the versions that were current in 2025: CIS AWS Foundations Benchmark v5.0, CIS Azure Foundations Benchmark v4.0, and CIS GCP Foundations Benchmark v4.0. CIS now offers newer ones (AWS 7.1, Azure 7.0 and GCP 5.0 in December 2026). Control numbers change between versions, so check which one your auditor wants and which one your tool has: Prowler 5.55 goes up to AWS 7.0, Azure 6.0 and GCP 5.0, and AWS Security Hub up to AWS 5.0.

```
CIS Benchmark Coverage Areas:
+-------------------+-------------------------+------------------------+
| Section           | AWS v5.0                | Azure v4.0             |
+-------------------+-------------------------+------------------------+
| Identity & Access | IAM policies, MFA, root | Azure AD, RBAC, PIM    |
| Logging           | CloudTrail, Config      | Activity Log, Diag     |
| Monitoring        | CloudWatch alarms       | Defender, Sentinel     |
| Networking        | VPC, SG, NACLs         | NSG, ASG, Firewall     |
| Storage           | S3 encryption, access   | Storage encryption     |
| Database          | RDS encryption          | (separate benchmark)   |
+-------------------+-------------------------+------------------------+

CIS Profile Levels:
  Level 1: Practical security settings that can be implemented without significant
           performance impact or reduced functionality
  Level 2: Defense-in-depth settings that may reduce functionality or require
           additional planning for implementation
```

### Step 2: Run Automated Assessment with Prowler

Execute comprehensive CIS benchmark scans using Prowler for automated control evaluation across AWS, Azure, and GCP.

```bash
# AWS CIS v5.0 assessment
prowler aws \
  --compliance cis_5.0_aws \
  --profile audit-account \
  --output-formats json-ocsf html csv \
  --output-directory ./cis-audit-$(date +%Y%m%d)

# Azure CIS v4.0 assessment
prowler azure \
  --compliance cis_4.0_azure \
  --az-cli-auth \
  --subscription-ids sub-id-1 sub-id-2 \
  --output-formats json-ocsf html csv \
  --output-directory ./cis-audit-azure-$(date +%Y%m%d)

# GCP CIS v4.0 assessment
prowler gcp \
  --compliance cis_4.0_gcp \
  --project-ids project-1 project-2 \
  --output-formats json-ocsf html csv \
  --output-directory ./cis-audit-gcp-$(date +%Y%m%d)

# AWS scan using ScoutSuite (its newest CIS ruleset for AWS is 1.2.0, so use Prowler above for CIS 5.0)
scout aws \
  --profile audit-account \
  --report-dir ./scout-report \
  --ruleset cis-1.2.0.json \
  --force
```

### Step 3: Interpret Results and Prioritize Remediation

Analyze audit results by section and severity. Prioritize Level 1 controls first as they represent fundamental security hygiene, then address Level 2 controls for defense in depth.

```bash
# List the failed checks of the AWS scan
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
```

### Step 4: Remediate Critical and High Controls

Address failed controls starting with the highest impact items. Use AWS Config remediation, Azure Policy, or Terraform to apply fixes systematically.

```bash
# CIS 1.3: Ensure no root user access key exists. The result should be 0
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

# CIS 3.1: Ensure CloudTrail is enabled in all regions
aws cloudtrail create-trail \
  --name organization-trail \
  --s3-bucket-name cloudtrail-logs-bucket \
  --is-multi-region-trail \
  --enable-log-file-validation \
  --kms-key-id arn:aws:kms:us-east-1:123456789012:key/key-id

aws cloudtrail start-logging --name organization-trail

# CIS 4.x: Configure CloudWatch metric filters and alarms. The trail must send its events to
# this log group: see --cloud-watch-logs-log-group-arn in "aws cloudtrail update-trail help"
aws logs put-metric-filter \
  --log-group-name CloudTrail/DefaultLogGroup \
  --filter-name UnauthorizedAPICalls \
  --filter-pattern '{ ($.errorCode = "*UnauthorizedOperation") || ($.errorCode = "AccessDenied*") }' \
  --metric-transformations metricName=UnauthorizedAPICalls,metricNamespace=CISBenchmark,metricValue=1

aws cloudwatch put-metric-alarm \
  --alarm-name UnauthorizedAPICalls \
  --namespace CISBenchmark --metric-name UnauthorizedAPICalls \
  --statistic Sum --period 300 --evaluation-periods 1 \
  --threshold 1 --comparison-operator GreaterThanOrEqualToThreshold \
  --alarm-actions arn:aws:sns:us-east-1:123456789012:security-alerts
```

### Step 5: Establish Continuous Compliance Monitoring

Deploy automated compliance monitoring to detect configuration drift between periodic audits. Use AWS Security Hub, Azure Policy, or GCP Security Command Center.

```bash
# AWS: Enable CIS v5.0 in Security Hub (the ARN names the region you run this in)
aws securityhub batch-enable-standards \
  --standards-subscription-requests '[
    {"StandardsArn": "arn:aws:securityhub:us-east-1::standards/cis-aws-foundations-benchmark/v/5.0.0"}
  ]'

# Azure: Assign the newest built-in CIS initiative (CIS Azure Foundations v3.0.0)
az policy assignment create \
  --name cis-azure-benchmark \
  --scope "/subscriptions/<sub-id>" \
  --policy-set-definition "470a962c-86a0-433b-803a-3c176b5ce79c"

# Schedule periodic Prowler assessments
# Run weekly via cron or CI/CD pipeline
0 2 * * 1 prowler aws --compliance cis_5.0_aws --output-formats csv --output-directory /opt/audits/weekly-$(date +\%Y\%m\%d)
```

## Key Concepts

| Term | Definition |
|------|------------|
| CIS Benchmark | Prescriptive security configuration guidelines developed by the Center for Internet Security through community consensus |
| Level 1 Profile | Practical security controls implementable without significant performance or functionality impact, representing security hygiene |
| Level 2 Profile | Defense-in-depth controls that may restrict functionality and require careful planning before implementation |
| Foundations Benchmark | CIS benchmark specifically for cloud providers covering IAM, logging, monitoring, networking, and storage security |
| Control ID | Unique numerical identifier for each CIS recommendation (e.g., in AWS v5.0, 1.3 for root access key checks, 2.1.1 for S3 bucket policies that deny HTTP) |
| Compliance Score | Percentage of CIS controls in a passing state, tracked over time to measure security posture improvement |
| Automated Assessment | Tool-driven evaluation of CIS controls using cloud provider APIs to check resource configurations against benchmark requirements |
| Remediation Runbook | Documented step-by-step procedure for fixing a specific failed CIS control, including pre-checks and validation |

## Tools & Systems

- **Prowler**: Open-source cloud security tool performing 300+ checks including CIS benchmark assessments for AWS, Azure, and GCP
- **ScoutSuite**: Multi-cloud security auditing tool with CIS benchmark rule sets generating HTML reports
- **AWS Security Hub**: Native AWS service supporting CIS AWS Foundations Benchmark as a security standard
- **Azure Policy**: Governance service with built-in CIS benchmark policy initiatives for automated compliance monitoring
- **GCP Security Command Center**: Native GCP service evaluating configurations against CIS GCP Foundations Benchmark

## Common Scenarios

### Scenario: Pre-Audit CIS Assessment for a SOC 2 Report

**Context**: A SaaS company preparing for a SOC 2 Type II report needs to demonstrate cloud security controls aligned to CIS benchmarks. The auditor requires evidence of continuous compliance monitoring across 45 AWS accounts.

**Approach**:
1. Run Prowler CIS v5.0 assessment across all 45 accounts to establish the baseline compliance score
2. Export results to CSV and categorize failures by section (IAM, Logging, Monitoring, Networking)
3. Map each CIS control to the relevant SOC 2 Trust Services Criteria (CC6.1, CC6.6, CC7.1, etc.)
4. Remediate all Level 1 control failures within 30 days and Level 2 within 60 days
5. Enable CIS v5.0 in AWS Security Hub for continuous monitoring and automated drift detection
6. Generate weekly compliance reports showing improvement trajectory for the auditor
7. Document exceptions for controls intentionally not implemented with risk acceptance justification

**Pitfalls**: Remediating controls without testing in a staging environment first can break production workloads. Ignoring Level 2 controls entirely weakens the audit narrative even if they are not strictly required.

## Output Format

```
CIS Benchmark Audit Report
============================
Cloud Provider: AWS
Benchmark Version: CIS AWS Foundations Benchmark v5.0
Accounts Assessed: 45
Assessment Date: 2026-12-07
Tool: Prowler v5.54.0

OVERALL COMPLIANCE SCORE: 73%

COMPLIANCE BY SECTION:
  1. Identity and Access Management:  68% (41/60 checks passed)
  2. Storage:                         82% (28/34 checks passed)
  3. Logging:                         91% (20/22 checks passed)
  4. Monitoring:                      55% (18/33 checks passed)
  5. Networking:                      78% (32/41 checks passed)

TOP FAILED CONTROLS (by affected accounts):
  [1.3]   Root account has active access keys           - 3/45 accounts
  [1.4]   MFA not enabled for root account              - 2/45 accounts
  [2.1.1] S3 bucket policy allows HTTP requests         - 12/45 accounts
  [3.1]   CloudTrail not multi-region                   - 8/45 accounts
  [4.3]   No alarm for root account usage               - 28/45 accounts
  [3.7]   VPC flow logs not enabled                     - 15/45 accounts
  [5.3]   Security groups open admin ports to 0.0.0.0/0 - 22/45 accounts

REMEDIATION PRIORITY:
  Critical (Fix within 7 days):  Root access keys, missing root MFA
  High (Fix within 30 days):     S3 HTTP access, CloudTrail, VPC flow logs
  Medium (Fix within 60 days):   CloudWatch alarms, security group restrictions
  Low (Fix within 90 days):      Level 2 controls, informational items
```

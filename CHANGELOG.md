# Changelog

What changed for people who use [risks.dev](https://risks.dev), newest first.

## 0.6.1 (December 26, 2026)

- **Fixed:** mistakes in 72 guides. The most serious:
  - [Docker Bench](https://risks.dev/wiki/guides/performing-docker-bench-security-assessment): one of its fixes replaced Docker's whole settings file and then kept Docker from starting. The [Docker daemon settings](https://risks.dev/wiki/guides/hardening-docker-daemon-configuration) did that too, because they named files that nothing creates.
  - [Stolen cloud credentials](https://risks.dev/wiki/guides/detecting-compromised-cloud-credentials): the steps that end an intruder's sessions left newer sessions, role sessions and old passwords working.
  - [42Crunch](https://risks.dev/wiki/guides/implementing-api-security-testing-with-42crunch): it installed an npm package that isn't from 42Crunch. If you installed `@42crunch/cicd-cli`, remove it.
  - [Harbor](https://risks.dev/wiki/guides/securing-container-registry-with-harbor): Harbor ignored its encryption key setting and used a default key that everyone knows.
  - [Infrastructure as code](https://risks.dev/wiki/guides/implementing-infrastructure-as-code-security-scanning): its example settings turned off the check for public S3 buckets.
- **Fixed:** build pipelines that couldn't fail. The steps for tfsec and ZAP passed whatever they found, the one for AFL++ passed when the fuzzer never started, and the one for [look-alike packages](https://risks.dev/wiki/guides/detecting-typosquatting-packages) saw no new packages.
- **Changed:** 30 guides use newer versions of GitHub actions, because GitHub has removed Node 20, which the old ones were built for. 14 guides have Sigma tags that Sigma accepts.
- **Changed:** the example setup for a [threat intelligence platform](https://risks.dev/wiki/guides/building-threat-intelligence-platform) uses Silo, a maintained copy of MinIO, because MinIO's own image is gone from Docker Hub.

## 0.6.0 (December 26, 2026)

- **Changed:** search understands everyday words and typing mistakes. "scam" finds the phishing guides, and "ransomeware" the ransomware ones. Exact terms such as "known exploited vulnerabilities" still find the guide that has them word for word.
- **Changed:** searches need about a tenth of the computing time they did.
- **Fixed:** mistakes in the 20 featured guides, each read from start to end against the makers' own documentation. The most serious were an [AWS policy](https://risks.dev/wiki/guides/securing-aws-iam-permissions) that would have blocked every role and workload, [Docker settings](https://risks.dev/wiki/guides/hardening-docker-containers-for-production) that stop Docker from starting, [SSH settings](https://risks.dev/wiki/guides/hardening-linux-endpoint-with-cis-benchmark) that a Linux server ignores, a line in the [ransomware guide](https://risks.dev/wiki/guides/performing-ransomware-response) that said LockBit isn't sanctioned, and a [Kubernetes check](https://risks.dev/wiki/guides/analyzing-kubernetes-audit-logs) that could never find a shell into a pod.
- **Changed:** the control numbers in the CIS guides for [Windows](https://risks.dev/wiki/guides/hardening-windows-endpoint-with-cis-benchmark), [Linux](https://risks.dev/wiki/guides/hardening-linux-endpoint-with-cis-benchmark) and [Docker](https://risks.dev/wiki/guides/hardening-docker-containers-for-production) match current benchmarks, and each guide says which one.

## 0.5.0 (December 26, 2026)

- **Added:** four guides made from other open projects:
  - [Attacks in GitHub audit logs](https://risks.dev/wiki/guides/analyzing-github-audit-logs-for-threats), from Panther's detection rules
  - [Hardening Macs](https://risks.dev/wiki/guides/hardening-macos-with-nist-security-baselines), from NIST's macOS Security Compliance Project
  - [Checking AI agent skills before you install them](https://risks.dev/wiki/guides/vetting-ai-agent-skills), from NVIDIA's SkillSpector
  - [Kubernetes rules with Kyverno](https://risks.dev/wiki/guides/enforcing-kubernetes-policies-with-kyverno), from the Kyverno project
- **Fixed:** mistakes in 74 defensive guides. The most serious was an [AWS WAF rule](https://risks.dev/wiki/guides/securing-api-gateway-with-aws-waf) that would have blocked every request to an API. Others were queries that didn't run, commands that Windows 11 no longer has, threat feeds that now need a free key, Kubernetes policies that the newest Kyverno ignores, IDs and standards that were replaced, and dead links.
- **Fixed:** a search for a guide's exact name could show a guide with a longer name first.
- **Changed:** in a search, a rare word now counts more than a common one. "MailItemsAccessed investigation" finds the Microsoft 365 mailbox guide first, not guides that only share the word "investigation".
- **Changed:** the defensive library grew from 648 to 652 guides.

## 0.4.0 (December 25, 2026)

- **Fixed:** Claude couldn't open 276 guides as skills, because of the way their headers were written.
- **Added:** seven guides made from other open projects:
  - [Entra ID account takeover](https://risks.dev/wiki/guides/detecting-entra-id-account-takeover-with-kql), [compromised devices](https://risks.dev/wiki/guides/investigating-compromised-devices-with-defender-xdr) and [compromised Microsoft 365 mailboxes](https://risks.dev/wiki/guides/investigating-compromised-microsoft-365-mailboxes-with-kql), from Bert-Jan's hunting queries
  - [Watching what AI agents do](https://risks.dev/wiki/guides/monitoring-ai-agent-activity-with-opentelemetry), from Vigil
  - [Google SecOps](https://risks.dev/wiki/guides/triaging-and-hunting-with-google-secops-mcp) and [CrowdStrike Falcon](https://risks.dev/wiki/guides/investigating-alerts-with-crowdstrike-falcon-mcp), from the MCP servers of Google and CrowdStrike
  - [Safer npm installs](https://risks.dev/wiki/guides/securing-npm-installs-against-supply-chain-attacks), from Liran Tal's npm security best practices
- **Changed:** the defensive library grew from 640 to 648 guides.

## 0.3.0 (December 25, 2026)

- **Added:** three tools (`list_tags`, `list_techniques` and `related_skills`), six ready-made prompts, and an address for every guide, so apps can load one as a skill.
- **Added:** three guides made from Splunk Security Content, on [VMware ESXi](https://risks.dev/wiki/guides/detecting-vmware-esxi-compromise-with-splunk), [Okta](https://risks.dev/wiki/guides/detecting-okta-account-takeover-with-splunk) and [fake CAPTCHA attacks](https://risks.dev/wiki/guides/detecting-clickfix-and-fake-captcha-attacks-with-splunk).
- **Fixed:** wrong AI labels on 88 guides, and mistakes in others.
- **Changed:** clearer tool descriptions, and clearer messages for input that can't be used.

## 0.2.0 (December 25, 2026)

- First version with public source code: 818 guides, two libraries (full and defensive) and the website.

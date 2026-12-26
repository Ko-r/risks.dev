# Changelog

What changed for people who use [risks.dev](https://risks.dev), newest first.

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

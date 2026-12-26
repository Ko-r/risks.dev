<img src="public/favicon.svg" alt="" width="56" height="56">

# risks.dev

**Security guides for your AI assistant.** A free, read-only [MCP](https://modelcontextprotocol.io) server with more than 800 step-by-step guides.

[![License: Apache 2.0](https://img.shields.io/badge/license-Apache_2.0-blue)](LICENSE)
[![Listed in the MCP Registry](https://img.shields.io/badge/MCP_Registry-listed-blue)](https://registry.modelcontextprotocol.io/?q=dev.risks)

[Website](https://risks.dev) · [Read the guides](https://risks.dev/wiki) · [Report a problem](https://github.com/Ko-r/risks.dev/issues/new/choose)

Connect it to Claude, Cursor, VS Code or any other app that supports MCP. Your assistant can then find the guide that fits your task and work through it with you. The guides cover incident response, threat hunting, digital forensics, malware analysis, cloud and container security, identity, networks, industrial systems, compliance and more.

- **Read-only:** it only returns text. It never scans, connects to or changes your systems.
- **Free, with no account:** searches from a connected app aren't saved. See [Privacy](https://risks.dev/privacy).
- **Open:** every guide names its author and license, and [NOTICE](NOTICE) lists every source.

## What's inside

### One MCP server, two libraries

| Library | What it has | Address |
| --- | --- | --- |
| **Defensive** | More than 650 guides for protecting systems and responding to attacks | `https://risks.dev/defense/mcp` |
| **Full** | Those guides, and others on attack techniques and penetration testing. Use the attack guides only on systems you own or have written permission to test | `https://risks.dev/mcp` |

### Where the guides come from

They're made from nine open security projects and two MCP servers, brought together in one place.

| Project | What it adds | Guides | License |
| --- | --- | --- | --- |
| [Anthropic-Cybersecurity-Skills](https://github.com/mukul975/Anthropic-Cybersecurity-Skills) by mukul975 | The base of the library: incident response, forensics, cloud, identity and much more | 818 | Apache 2.0 |
| [Splunk Security Content](https://github.com/splunk/security_content) by Splunk | Splunk searches for attacks on [VMware ESXi](https://risks.dev/wiki/guides/detecting-vmware-esxi-compromise-with-splunk) and [Okta](https://risks.dev/wiki/guides/detecting-okta-account-takeover-with-splunk), and for [fake CAPTCHA pages](https://risks.dev/wiki/guides/detecting-clickfix-and-fake-captcha-attacks-with-splunk) | 3 | Apache 2.0 |
| [Hunting Queries & Detection Rules](https://github.com/Bert-JanP/Hunting-Queries-Detection-Rules) by Bert-Jan | Microsoft Sentinel and Defender searches for compromised [accounts](https://risks.dev/wiki/guides/detecting-entra-id-account-takeover-with-kql), [devices](https://risks.dev/wiki/guides/investigating-compromised-devices-with-defender-xdr) and [mailboxes](https://risks.dev/wiki/guides/investigating-compromised-microsoft-365-mailboxes-with-kql) | 3 | BSD 3-Clause |
| [Panther Analysis](https://github.com/panther-labs/panther-analysis) by Panther Labs | [Finding attacks in GitHub audit logs](https://risks.dev/wiki/guides/analyzing-github-audit-logs-for-threats) | 1 | Apache 2.0 |
| [macOS Security Compliance Project](https://github.com/usnistgov/macos_security) by NIST, NASA, DISA and Los Alamos National Laboratory | [Hardening Macs](https://risks.dev/wiki/guides/hardening-macos-with-nist-security-baselines) | 1 | CC BY 4.0 |
| [Kyverno Policies](https://github.com/kyverno/policies) by the Kyverno project | [Rules for Kubernetes clusters](https://risks.dev/wiki/guides/enforcing-kubernetes-policies-with-kyverno) | 1 | Apache 2.0 |
| [SkillSpector](https://github.com/NVIDIA/SkillSpector) by NVIDIA | [Checking AI agent skills before you install them](https://risks.dev/wiki/guides/vetting-ai-agent-skills) | 1 | Apache 2.0 |
| [Vigil](https://github.com/Vigil-SOC/vigil) by Vigil SOC | [Watching what AI agents do](https://risks.dev/wiki/guides/monitoring-ai-agent-activity-with-opentelemetry) | 1 | Apache 2.0 |
| [npm Security Best Practices](https://github.com/lirantal/npm-security-best-practices) by Liran Tal | [Safer npm installs](https://risks.dev/wiki/guides/securing-npm-installs-against-supply-chain-attacks) | 1 | Apache 2.0 |

| MCP server | What it adds | Guides | License |
| --- | --- | --- | --- |
| [Google Security Operations and Threat Intelligence](https://github.com/google/mcp-security) by Google | [Triaging alerts and hunting for threats with it](https://risks.dev/wiki/guides/triaging-and-hunting-with-google-secops-mcp) | 1 | Apache 2.0 |
| [falcon-mcp](https://github.com/CrowdStrike/falcon-mcp) by CrowdStrike | [Investigating alerts with it](https://risks.dev/wiki/guides/investigating-alerts-with-crowdstrike-falcon-mcp) | 1 | MIT |

There's also a guide for [checking any MCP server](https://risks.dev/wiki/guides/auditing-mcp-servers-for-tool-poisoning) before you trust it.

Thank you to everyone who shares their work. risks.dev is an independent project. It isn't affiliated with Anthropic or any of the projects and companies above, and none of them checked or approved it.

## Connect your app

Pick one of the two addresses above. These examples use the defensive library.

**Claude:** open Settings, then Connectors, and choose to add a custom connector. Paste the address.

**Claude Code:** run this in your terminal.

```bash
claude mcp add --transport http risks-dev https://risks.dev/defense/mcp
```

**Cursor:** add this to `~/.cursor/mcp.json`.

```json
{
  "mcpServers": {
    "risks-dev": {
      "url": "https://risks.dev/defense/mcp"
    }
  }
}
```

**VS Code:** add this to `.vscode/mcp.json` in your project.

```json
{
  "servers": {
    "risks-dev": {
      "type": "http",
      "url": "https://risks.dev/defense/mcp"
    }
  }
}
```

Any other app that supports MCP over Streamable HTTP works with the same address.

Then ask for what you need:

- Find a guide for investigating a suspicious Kubernetes audit log.
- How should I prepare for a CMMC Level 2 assessment?
- Which guides cover MITRE technique T1555?

## What the server offers

| Tool | What it does |
| --- | --- |
| `search_skills` | Finds guides by task, tool, topic, or MITRE or NIST ID |
| `get_skill` | Returns one guide in full |
| `related_skills` | Finds guides like one you name |
| `list_subdomains` | Lists the subjects, with the number of guides in each |
| `list_tags` | Lists the topics and tools that guides are tagged with |
| `list_techniques` | Lists the MITRE ATT&CK, MITRE ATLAS, NIST CSF and NIST AI RMF IDs that guides cover |

It also has six ready-made prompts, such as triaging a phishing email. Every guide has its own address, `skill://{name}/SKILL.md`, and apps that support the [MCP Skills extension](https://modelcontextprotocol.io/extensions/skills/overview) can load it as a skill.

AI apps without MCP can use the [search address](https://risks.dev/.well-known/search?q=phishing) or start from [llms.txt](https://risks.dev/llms.txt).

## How the guides are checked

- **Every guide's file** is tested for hidden text, real keys, a broken header and text that could give an AI orders.
- **Every day,** a checkup confirms that the packages and downloads in the guides still exist, and that tools with a fixed version still match the maker's files.
- **More than 330 guides have been corrected.** A note at the top of each one says what we changed.

Most commands in the guides haven't been run by us, and they can be wrong or out of date. Review a command before you run it, and [tell us](https://github.com/Ko-r/risks.dev/issues/new/choose) when something is wrong.

## Run it yourself

risks.dev is one [Cloudflare Worker](https://developers.cloudflare.com/workers/) with no database.

```bash
npm install
npm test
npm run dev      # http://localhost:8787
```

- [Development](docs/development.md): how the code is laid out, built and deployed
- [Growing the library](docs/growing.md): how new guides are found, tested and added
- [Changelog](CHANGELOG.md): what changed and when

## Help and contributing

- **A mistake in a guide, or an idea for one:** [open an issue](https://github.com/Ko-r/risks.dev/issues/new/choose), or see [CONTRIBUTING.md](CONTRIBUTING.md) to fix it yourself.
- **A security problem:** follow [SECURITY.md](SECURITY.md). Please don't open a public issue.
- **Anything else:** [support@risks.dev](mailto:support@risks.dev)

## License

The code is under the [Apache License 2.0](LICENSE). Each guide keeps its author's license, named in its header, and [NOTICE](NOTICE) lists every source.

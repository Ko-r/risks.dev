# Claude connector directory: submission draft

Drafted December 18, 2026 from Anthropic's current docs, and updated December 25,
2026. Not submitted. The portal has to load the tools again once version 0.3.0 is live.
Submit at https://claude.ai/directory/manage: choose **Submit new**, then **MCP connector**.

This submits the defensive library (648 guides), not the full one (828).

Items marked **YOU** need your answer.

## 1. Connection

- Server URL: `https://risks.dev/defense/mcp`
- Users connect to different URLs: No

## 2. Tools

These load from the server. All six have titles and are marked read-only.

| Tool | What it does |
|---|---|
| `search_skills` | Finds guides that match a task |
| `get_skill` | Returns the full text of one guide |
| `list_subdomains` | Lists subjects with the number of guides in each |
| `list_tags` | Lists tags with the number of guides that have each |
| `list_techniques` | Lists MITRE and NIST IDs with the number of guides that have each |
| `related_skills` | Finds guides like one you name |

The server also has six ready-made prompts, and every guide is a resource that can
be loaded as a skill.

## 3. Listing

**Name** (100 characters at most)

<!-- name -->
risks.dev Defensive Security Guides
<!-- /name -->

**One-liner** (200 at most)

<!-- oneliner -->
Search and read more than 600 step-by-step guides for protecting systems, spotting attacks, responding to incidents and preparing for compliance.
<!-- /oneliner -->

**Description** (2,000 at most)

<!-- description -->
risks.dev gives Claude a searchable library of more than 600 step-by-step defensive security guides. Describe a task, and Claude can find the guides that fit and read the one you need.

What's covered
- Incident response, digital forensics and malware analysis
- Cloud, container, network and endpoint security
- Threat hunting, detection and threat intelligence
- Identity, zero trust and compliance, including CMMC and NIST CSF
- DevSecOps, vulnerability management and industrial systems

How it works
- Search by task, tool, topic or MITRE ATT&CK ID.
- Read a guide in full, including its steps and the tools it uses, then find others like it.
- Browse by subject, tag or technique.
- Start from a ready-made prompt, such as triaging a phishing email.

What to know before you connect
- It's read-only. It returns text, and never scans, connects to or changes your systems.
- It's free and needs no account.
- Guides mainly about attacking or penetration testing are left out. The rest may describe how an attack works so you can recognize and stop it, and some include a test to run on your own systems.
- The guides come from open-source projects and can be wrong or out of date. Review commands before running them.

Most guides are by mukul975, from an open-source library used under the Apache 2.0 license. The rest are made from open-source work by Splunk, Bert-Jan, Vigil and Liran Tal. Each guide names its author and license. risks.dev is an independent project and isn't affiliated with or endorsed by Anthropic or any of them.
<!-- /description -->

- Categories (one to five): **YOU** pick from the portal's list. Closest fits are likely security and developer tools.
- Documentation URL: `https://risks.dev/defense`
- Privacy policy URL: `https://risks.dev/privacy`
- Support contact: `support@risks.dev`
- Icon: `public/favicon.svg`. The docs don't give a file format. If the portal refuses SVG, a PNG copy is needed.
- URL slug: `risks-dev-defense`. **This is permanent once published.**

## 4. Use cases

**Primary use cases**

1. Responding to an incident: find and follow a guide for the kind of attack or log involved.
2. Securing systems: look up hardening and review steps for cloud, containers and identity.
3. Preparing for compliance: find guides for frameworks such as CMMC and NIST CSF.

**Example prompts** (searches checked on December 25, 2026)

| Prompt | Top guide found |
|---|---|
| Find a guide for investigating suspicious Kubernetes audit logs. | `analyzing-kubernetes-audit-logs` |
| How should I prepare for a CMMC Level 2 assessment? | `achieving-cmmc-level-2-compliance` |
| Find a guide for hardening our Docker containers. | `hardening-docker-containers-for-production` |
| Walk me through responding to a ransomware incident. | `performing-ransomware-response` |

**What users need first:** Nothing. No account, plan or setup on risks.dev.

**Reads or writes data:** Reads only.

## 5. Company

- Company name: risks.dev
- Website: `https://risks.dev`
- Primary contact for review updates: `support@risks.dev`

## 6. Authentication

No sign-in. The server provides only public content.

## 7. Data handling

- Underlying API: your own. The server runs on risks.dev and calls no outside API.
- The guide text is third-party content, hosted on risks.dev under open licenses: Apache 2.0, and BSD 3-Clause for three guides.
- Personal health data: No
- Sponsored content: No

## 8. Test and launch

The first version was checked live on December 18, 2026 with MCP Inspector, the test tool Anthropic suggests. After version 0.3.0 is live, run `npm run test:live`: it tries every tool, prompt and guide, and checks that none of the 180 left-out guides can be opened.

**YOU** still need to try it in Claude before confirming this step:

1. In Claude, open Settings, then Connectors, and add a custom connector with `https://risks.dev/defense/mcp`.
2. Start a chat, turn the connector on, and try the prompts above.
3. Try the other tools: "List the security subjects and how many guides each has", "Which tags mention Kubernetes?", "Which MITRE ATT&CK techniques have the most guides?" and "Find guides like the ransomware one."

## 9. Compliance

**YOU** make all seven acknowledgments. The facts behind each:

| Topic | What's true today |
|---|---|
| Directory guidelines | Guides mainly about attacking are left out. See "Remaining risk" below |
| First-party API use | The server is yours and calls no outside API |
| Financial transactions | None |
| AI media generation | None |
| Prompt injection | Tool descriptions only describe the tools. `npm test` scans every guide for hidden text and for text that could give an AI orders. Nothing is hidden. Six guides have such text, five as examples of attacks and one as a line in a drill for people. A reviewer or scanner could still flag them |
| Conversation data | The server receives only the search words, a guide's name or a prompt's topic. Its code doesn't store or log them |
| Public documentation | https://risks.dev/defense and https://risks.dev/support |

The directory terms also have you promise that you hold the rights to what you provide, and agree to cover Anthropic's costs from claims about your software. Read them before you submit:
https://support.claude.com/en/articles/13145338-anthropic-software-directory-terms

## Remaining risk

- 178 guides that are mainly about attacking, or testing systems for weaknesses, are left out, and so are two about other companies' MCP servers. They're listed in `docs/defense-left-out.md`.
- They were chosen from names, descriptions, subjects and a search for attack commands. Not every kept guide was read in full, so a reviewer could still object to one.
- The full library stays public at `https://risks.dev/mcp`, and the website links to it. The documentation page says so openly. If a reviewer asks, say the same.
- Anthropic can refuse or remove a listing for any reason.

## Before you submit

- A paid Claude plan: Pro, Max, Ultra, Team or Enterprise
- A test email to `support@risks.dev` that reaches your inbox
- The Claude test in step 8

## After you submit

Anthropic scans the submission automatically and by default lists it with a **Community** label. Some submissions also get a human review, with no fixed time. Status appears in the same portal.

## Sources

- https://claude.com/docs/connectors/building/submission.md
- https://claude.com/docs/connectors/building/review-criteria.md
- https://claude.com/docs/directory/publish.md
- https://support.claude.com/en/articles/13145358-anthropic-software-directory-policy
- https://www.anthropic.com/legal/aup

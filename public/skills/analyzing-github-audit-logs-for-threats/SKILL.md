---
name: analyzing-github-audit-logs-for-threats
description: Find attacks in a GitHub organization's audit log. Covers saving the log before events disappear, which events matter and why (two-factor login or single sign-on switched off, branch protection removed, secret scanning disabled, private repositories made public, new owners, apps, webhooks, deploy keys and self-hosted runners), many repositories cloned at once, a Python script that points these out, following a stolen token, and what to do first. Use when a GitHub account or token may be compromised, or when choosing which GitHub events should raise an alert.
domain: cybersecurity
subdomain: threat-detection
tags:
  - github
  - audit-log
  - source-code
  - account-takeover
  - stolen-token
  - branch-protection
  - secret-scanning
  - webhooks
  - self-hosted-runner
  - supply-chain-security
version: '1.0'
author: Panther Labs
license: Apache-2.0
source: https://github.com/panther-labs/panther-analysis/tree/18dd7fcd821a5f3547f4ac9358e29e9142437f11/rules/github_rules
mitre_attack:
  - T1078.004
  - T1098
  - T1195.002
  - T1213.003
  - T1556
  - T1567
  - T1677
  - T1685
nist_csf:
  - DE.CM-03
  - DE.CM-06
  - DE.AE-02
  - DE.AE-03
  - RS.AN-03
---

# Analyzing GitHub Audit Logs for Threats

> **Note from risks.dev:** This guide was made from the GitHub rules in [Panther's detection library](https://github.com/panther-labs/panther-analysis) (Apache License 2.0). We put what they look for into one list and one script, and checked every event name against GitHub's own list in December 2026. Three of Panther's names aren't in it, so we use GitHub's: `org.disable_saml`, `org.enable_saml` and `secret_scanning_push_protection.bypass`. We added more events from that list, and the check for many copied repositories. The script gives the same answer as Panther's rules for 58 of their 59 sample events. The other one is on purpose: we also report default workflow permissions that are set for the first time. We tested it on a made-up attack too, but not on a real organization's log.

## When to Use

- An account, token or computer with access to your GitHub organization may be compromised
- You want to know if someone weakened your organization's protection
- You're choosing which GitHub events should raise an alert

To make the workflows themselves safer, use `securing-github-actions-workflows`. For a bad package or build, use `hunting-for-supply-chain-compromise`.

## Prerequisites

- **The owner role.** Only owners can open an organization's audit log.
- **Python 3.9 or newer** for the script. It needs nothing else.
- **The right plan.** What you can see depends on it:

| | Free and Team | Enterprise Cloud |
| --- | --- | --- |
| **Settings, people, apps, repositories** | Last 180 days, on the website or as a file | The same, and through the API |
| **Git events, such as clone and push** | No | Last 7 days, as a JSON file or through the API |
| **IP addresses** | After you switch them on in the audit log's settings | The same |
| **Sending the log to your own system** | No | Yes, if the organization belongs to an enterprise account |

## Workflow

### Step 1: Save the log

Do this before anything else, because old events disappear. Git events are gone after a week.

**On the website:** open the organization's **Settings**. In the "Archive" part of the sidebar, choose **Logs**, then **Audit log**, then **Export** and **JSON**. It shows three months unless you search for a date, such as `created:>=2026-08-01`.

**With the API,** on Enterprise Cloud, using the [GitHub CLI](https://cli.github.com):

```bash
gh auth refresh --scopes read:audit_log
gh api --paginate -X GET orgs/YOUR-ORG/audit-log -f include=all -F per_page=100 \
  -f phrase='created:>=2026-12-01' --jq '.[]' > audit.jsonl
```

`include=all` adds the Git events. The file has names and maybe IP addresses in it, so store it where only the people working on this can read it.

### Step 2: Know what to look for

- **Strong sign:** rarely done, and it weakens your protection or opens a door. Ask about it the same day.
- **Unusual:** can be normal. Compare it with planned work.
- **Broad:** common. It only helps next to other results.

These marks are our judgment, so change them where you know better.

**Protection that's switched off:**

| Event | Mark | What it means |
| --- | --- | --- |
| `org.disable_two_factor_requirement` | Strong sign | Members no longer need two-factor login |
| `org.disable_saml` | Strong sign | Single sign-on is off |
| `org.enable_saml`, `org.update_saml_provider_settings` | Strong sign | Logins may now go through someone else's login service |
| `org.disable_oauth_app_restrictions` | Strong sign | Apps no longer need an owner's approval |
| `ip_allow_list.disable` | Strong sign | Any address can get in. `ip_allow_list_entry.create` adds one, and is unusual |
| `audit_log_streaming.destroy`, `audit_log_streaming.update`, `org.disable_source_ip_disclosure` | Strong sign | You lose evidence |
| `protected_branch.destroy`, `repository_ruleset.destroy` | Strong sign | Code can reach the branch without a review |
| `repository_ruleset.update` | Unusual | The rules changed. It's a strong sign if `ruleset_enforcement` is now `disabled` |
| `protected_branch.policy_override` | Unusual | An administrator went around the rules once |
| `secret_scanning.disable`, `repository_secret_scanning.disable`, `repository_secret_scanning_push_protection.disable` | Strong sign | Keys in the code are no longer found or stopped |
| `secret_scanning_push_protection.bypass` | Unusual | Someone pushed a key in spite of the warning |
| `org.advanced_security_disabled_on_all_repos`, `repo.advanced_security_disabled` | Strong sign | GitHub Advanced Security is off |
| `dependabot_alerts.disable`, `dependabot_security_updates.disable`, `repository_vulnerability_alerts.disable` | Unusual | No more warnings or fixes for packages with known holes |

**New ways in:**

| Event | Mark | What it means |
| --- | --- | --- |
| `org.update_member` | Strong sign | Someone became an owner, or stopped being one |
| `org.add_member`, `org.add_outside_collaborator`, `repo.add_member` | Unusual | A new person has access |
| `integration_installation.create`, `org.oauth_app_access_approved`, `personal_access_token.access_granted` | Unusual | A new app or token has access |
| `hook.create`, `hook.config_changed` | Unusual | A webhook sends news about your code to a new address |
| `org.register_self_hosted_runner`, `repo.register_self_hosted_runner` | Unusual | Another computer runs your workflows. The Shai-Hulud 2.0 worm added infected computers this way |
| `org.set_default_workflow_permissions`, `org.set_workflow_permission_can_approve_pr`, and the same with `repo.` | Unusual | Workflows may now change code or approve pull requests |
| `public_key.create` | Broad | A new SSH key or deploy key. A deploy key keeps working after the person who added it leaves |

**Code and keys that get out:**

| Event | Mark | What it means |
| --- | --- | --- |
| `repo.access` | Strong sign | A repository's visibility changed. It's broad if it's now private or internal |
| `git.clone`, `git.fetch`, `repo.download_zip` | Unusual | One account copies 20 or more repositories within an hour |
| `repo.transfer_start`, `repo.transfer_outgoing`, `migration.create`, `migration.download`, `repo.destroy` | Unusual | A repository was moved away, exported or deleted |
| `secret_scanning_alert.create` | Unusual | GitHub found a key in your code. `secret_scanning_alert.public_leak` means it's public, which is a strong sign |

**Programs that don't belong there:** npm, Yarn, pip, RubyGems and Cargo install packages. If one of them is the `user_agent` of a change to a repository or a setting, someone may be using a stolen token or pretending to be that program. Git and GitHub Packages events are normal for them.

### Step 3: Run the script

Save this as `github_audit.py`. It also knows the enterprise versions of these events, which start with `business`.

```python
"""Point out risky events in GitHub audit log files. It only reads files and sends nothing."""
import gzip
import json
import re
import sys
from collections import defaultdict
from datetime import datetime, timezone

MANY_REPOS = 20  # different repositories one account copies within an hour

STRONG = """
org.disable_two_factor_requirement business.disable_two_factor_requirement
org.disable_saml business.disable_saml business.disable_oidc
org.enable_saml org.update_saml_provider_settings
org.disable_oauth_app_restrictions ip_allow_list.disable
org.disable_source_ip_disclosure business.disable_source_ip_disclosure
audit_log_streaming.destroy audit_log_streaming.update
protected_branch.destroy repository_ruleset.destroy
secret_scanning.disable repository_secret_scanning.disable business_secret_scanning.disable
repository_secret_scanning_push_protection.disable business_secret_scanning_push_protection.disable
org.advanced_security_disabled_on_all_repos repo.advanced_security_disabled
business_advanced_security.disabled
org.update_member business.add_admin secret_scanning_alert.public_leak
""".split()

UNUSUAL = """
protected_branch.policy_override repository_ruleset.update secret_scanning_push_protection.bypass
secret_scanning_new_repos.disable org.advanced_security_disabled_for_new_repos
dependabot_alerts.disable dependabot_alerts_new_repos.disable repository_vulnerability_alerts.disable
dependabot_security_updates.disable dependabot_security_updates_new_repos.disable
org.add_member org.add_outside_collaborator repo.add_member org.update_default_repository_permission
integration_installation.create integration_installation.repositories_added
org.oauth_app_access_approved personal_access_token.access_granted
hook.create hook.config_changed ip_allow_list_entry.create
org.register_self_hosted_runner repo.register_self_hosted_runner
org.set_default_workflow_permissions repo.set_default_workflow_permissions
org.set_workflow_permission_can_approve_pr repo.set_workflow_permission_can_approve_pr
repo.transfer_start repo.transfer_outgoing repo.destroy migration.create migration.download
secret_scanning_alert.create
""".split()

BROAD = """
public_key.create hook.destroy repository_ruleset.create
org.enable_two_factor_requirement org.enable_oauth_app_restrictions
""".split()

SIGN = {name: sign for sign, names in (("STRONG", STRONG), ("UNUSUAL", UNUSUAL), ("BROAD", BROAD)) for name in names}
COPIES = ("git.clone", "git.fetch", "repo.download_zip")
PACKAGE_TOOL = re.compile(r"\b(npm|yarn|pip|cargo|RubyGems)/\d", re.IGNORECASE)


def read(path):
    """Reads a list, one event per line, or several lists in a row, also when compressed."""
    data = (gzip.open if path.endswith(".gz") else open)(path, "rb").read()
    text = data.decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig").strip()
    decoder, at = json.JSONDecoder(), 0
    while at < len(text):
        value, at = decoder.raw_decode(text, at)
        yield from value if isinstance(value, list) else [value]
        while at < len(text) and text[at].isspace():
            at += 1


def get(event, name):
    return event.get(name) or (event.get("data") or {}).get(name)


def judge(event):
    """Returns how strong a sign this event is, and a note, or nothing."""
    action = event.get("action") or ""
    if action == "repo.access":
        visibility = get(event, "visibility")
        return ("BROAD" if visibility in ("private", "internal") else "STRONG"), f"now {visibility or 'changed'}"
    if action == "repo.create" and get(event, "visibility") == "public":
        return "BROAD", "new public repository"
    if action == "repository_ruleset.update" and get(event, "ruleset_enforcement") == "disabled":
        return "STRONG", "ruleset switched off"
    if action in SIGN:
        note = get(event, "permission") or get(event, "default_workflow_permissions_value")
        return SIGN[action], str(note or "")
    if action not in COPIES and not action.startswith("packages."):
        tool = PACKAGE_TOOL.search(event.get("user_agent") or "")
        if tool:
            return "UNUSUAL", f"done by a program that calls itself {tool.group(1)}"


def moment(event):
    stamp = event.get("@timestamp") or event.get("created_at")
    return stamp / 1000 if isinstance(stamp, (int, float)) else 0


def show(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%d %H:%M") if seconds else "no time"


if len(sys.argv) < 2:
    sys.exit("Usage: python github_audit.py audit.json [more files]")
events = sorted((e for path in sys.argv[1:] for e in read(path)), key=moment)
found, copied = [], defaultdict(set)
for event in events:
    who = event.get("actor") or "unknown"
    verdict = judge(event)
    if verdict:
        where = event.get("repo") or event.get("org") or event.get("business") or ""
        found.append((verdict[0], moment(event), who, event["action"], where, verdict[1], event))
    if event.get("action") in COPIES and moment(event):
        half = int(moment(event) // 1800)  # an hour starts every 30 minutes, so none is cut in two
        for start in (half - 1, half):
            copied[who, start].add(event.get("repo"))
busiest = {}  # the busiest hour of each account and day
for (who, start), repos in copied.items():
    if len(repos) >= MANY_REPOS and len(repos) > len(busiest.get((who, start // 48), (0, ()))[1]):
        busiest[who, start // 48] = start, repos
for (who, _), (start, repos) in busiest.items():
    found.append(("UNUSUAL", start * 1800, who, "many copies", "", f"{len(repos)} repositories in one hour", {}))

for sign in ("STRONG", "UNUSUAL", "BROAD"):
    for level, time, who, action, where, note, event in found:
        if level == sign:
            token = event.get("hashed_token")
            way = event.get("programmatic_access_type") or ""
            extra = "; ".join(x for x in (note, way, token and f"token {token}", event.get("actor_ip")) if x)
            print(f"{sign:8}{show(time)}  {who}  {action}  {where}  {extra}".rstrip())

print(f"\n{len(events)} events read, {len(found)} to look at")
people = defaultdict(list)
for level, time, who, action, *_ in found:
    people[who].append((level, time, action))
for who, items in sorted(people.items(), key=lambda p: -len({action for _, _, action in p[1]})):
    strong = sum(level == "STRONG" for level, *_ in items)
    times = [time for _, time, _ in items]
    print(f"  {who}: {len({a for *_, a in items})} kinds, {strong} strong, {show(min(times))} to {show(max(times))}")
```

```bash
python github_audit.py audit.jsonl
```

It prints the strong signs first, in UTC, and then a list of accounts. This is from our made-up attack:

```text
STRONG  2025-12-25 03:12  dee  org.disable_two_factor_requirement  acme  Personal access token (classic); token EXAMPLEHASH=; 203.0.113.7
STRONG  2025-12-25 03:34  dee  repo.access  acme/secret-1  now public; Personal access token (classic); token EXAMPLEHASH=; 203.0.113.7

193 events read, 9 to look at
  dee: 9 kinds, 5 strong, 2025-12-25 02:30 to 2025-12-25 03:37
```

**Look at the accounts first.** Several kinds of results from one account within a short time say much more than one.

Backup and build accounts copy many repositories every day. Find out what's normal for them, and change `MANY_REPOS` if needed.

### Step 4: Look into each result

1. **Ask the person,** by phone or face to face. Whoever has their account may also read their messages.
2. **See how it was done.** `programmatic_access_type` names the kind of token or key. If it's empty, it was done on the website. Compare `user_agent`, the country in `actor_location`, and the IP address with what that person normally uses.
3. **Follow the token.** On Enterprise Cloud, copy `hashed_token` from the result and search the audit log for `hashed_token:"VALUE"`. This finds everything else the token did, except Git events. Those are in the file from step 1.
4. **If you only have the token itself,** this makes the value to search for: `printf %s "$TOKEN" | openssl dgst -sha256 -binary | base64`
5. **Look at the hour before and after** each result, for all accounts.
6. **Ask the person for their own security log,** under **Settings** > **Security log** in their account. It covers 90 days, and logins to personal accounts are only shown there.

### Step 5: If it's an attack

Save the log again first. A support ticket doesn't keep it for you.

1. **Stop the access.** Revoke the token, or remove the account from the organization. If you have the token itself, GitHub's [credential revocation API](https://docs.github.com/en/rest/credentials/revoke) can revoke it no matter whose it is.
2. **Remove what they added:** owners, members, apps, webhooks, keys, runners and workflows.
3. **Close what they opened.** Make repositories private again and turn the protection back on.
4. **Read every change** that reached a branch while its protection was off.
5. **Replace every key** that was in a copied repository, or that a workflow could read.

### Step 6: Get told next time

- **Enterprise Cloud:** [send the log to your own system](https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/streaming-the-audit-log-for-your-enterprise), including API requests, and make an alert for each strong sign. Turn on IP addresses too.
- **Free and Team:** an organization webhook can report many of these changes when they happen. Useful events are `repository`, `public`, `member`, `organization`, `deploy_key`, `branch_protection_rule`, `repository_ruleset` and `secret_scanning_alert`. Or export the log each week and run the script.

## What the Log Doesn't Show

- **Reading isn't logged.** Looking at code in the browser leaves nothing behind.
- **Repositories in personal accounts** aren't in your organization's log. Malware often creates new public ones there to drop off stolen keys.
- **An owner's account** can do all of this with real permissions. The log says which account did it, not who was using it.

## Verification

- The file from step 1 goes back as far as you need, and on Enterprise Cloud it has events that start with `git.`
- In a test repository, make a ruleset and delete it. After a new export, the script shows `repository_ruleset.destroy` as a strong sign.
- Every strong sign has a person who confirms it, or an open incident
- An alert reaches someone when you repeat the test

## References

- [Panther's GitHub rules](https://github.com/panther-labs/panther-analysis/tree/18dd7fcd821a5f3547f4ac9358e29e9142437f11/rules/github_rules), the source of this guide
- [Audit log events for your organization](https://docs.github.com/en/organizations/keeping-your-organization-secure/managing-security-settings-for-your-organization/audit-log-events-for-your-organization)
- [Reviewing the audit log](https://docs.github.com/en/organizations/keeping-your-organization-secure/managing-security-settings-for-your-organization/reviewing-the-audit-log-for-your-organization)
- [Identifying audit log events performed by an access token](https://docs.github.com/en/enterprise-cloud@latest/organizations/keeping-your-organization-secure/managing-security-settings-for-your-organization/identifying-audit-log-events-performed-by-an-access-token)
- [GitHub: Investigation areas for security incidents](https://docs.github.com/en/code-security/reference/security-incident-response/investigation-areas)
- [GitHub: Responding to a security incident](https://docs.github.com/en/code-security/tutorials/secure-your-organization/respond-to-a-security-incident)
- [Wiz: Shai-Hulud 2.0](https://www.wiz.io/blog/shai-hulud-2-0-ongoing-supply-chain-attack)
- [MITRE ATT&CK: Code Repositories](https://attack.mitre.org/techniques/T1213/003/)

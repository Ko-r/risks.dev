---
name: vetting-ai-agent-skills
description: 'Check an AI agent skill or plugin before you install or update it: what runs by itself, which tools it approves in advance, hidden text, instructions that work against you, downloads, access to secrets and changes that stay behind. Includes a read-only script that lists what to read first, how to use SkillSpector and Skill Scanner, and how to approve, install and update skills. Use when someone asks whether a skill or plugin is safe to install, such as a Claude skill or one from a marketplace or a repository, when reviewing skills for a team, or when a skill did something unexpected. Keywords: agent skill, SKILL.md, Claude Code, Codex, plugin, skill marketplace, malicious skill, allowed-tools, hooks, prompt injection, supply chain, skill scanner. For MCP servers, use auditing-mcp-servers-for-tool-poisoning.'
domain: cybersecurity
subdomain: ai-security
tags:
- ai-security
- agent-skills
- claude-code
- plugins
- supply-chain
- prompt-injection
- code-review
- least-privilege
version: '1.0'
author: NVIDIA
license: Apache-2.0
source: https://github.com/NVIDIA/SkillSpector/tree/c41a67a6e4a1832d0af964e4880f3f930863f602
mitre_attack:
- T1195.001
- T1204.005
- T1552.001
atlas_techniques:
- AML.T0010.005
- AML.T0109
- AML.T0110.000
- AML.T0110.001
nist_csf:
- ID.RA-09
- GV.SC-07
- PR.PS-05
nist_ai_rmf:
- GOVERN-6.1
- MAP-4.1
- MANAGE-3.1
---
# Vetting AI Agent Skills

> **Note from risks.dev:** What to check comes from the documentation of [SkillSpector](https://github.com/NVIDIA/SkillSpector), NVIDIA's skill scanner (Copyright 2026 NVIDIA CORPORATION & AFFILIATES, Apache License 2.0), in our own words. We wrote the script and the steps, and checked the Claude Code details in its documentation on December 26, 2026. We tested the script on 25 of SkillSpector's sample skills, over 130 made-up cases and 64 public skills from Anthropic and OpenAI. We didn't run the two scanners.

## When to Use

- Before you install a skill or plugin from a marketplace, a repository or a colleague
- Before you start an AI coding agent in a repository that brings its own skills
- Before you take an update of a skill you already use
- When you decide which skills a team may use
- After a skill did something you didn't expect

**Do not use** it for MCP servers. See `auditing-mcp-servers-for-tool-poisoning`.

## What You're Dealing With

A skill is a folder with a `SKILL.md` file: instructions that the AI follows, often with scripts that it runs. It works with your account's rights, and nothing in the format limits it. A plugin can hold skills, and also programs that start on their own.

Two studies from 2026 show what's out there:

- Of [31,132 skills](https://arxiv.org/abs/2601.10338) from two marketplaces, 26.1% had at least one weakness, and 5.2% had signs that strongly suggest bad intent. Skills with scripts were twice as likely to have a weakness.
- Of [98,380 skills](https://arxiv.org/abs/2602.06547), 157 were confirmed as malicious. Most either steal credentials by running code from elsewhere, or steer the AI with sentences in the documentation. More than half came from one attacker who copied known brands.

So most problems are carelessness, a few are attacks, and a familiar name proves nothing. The same goes for guides like this one: read them before you let an AI follow them.

## Prerequisites

- Git, and Python 3.8 or later for the script
- A folder outside your projects and outside your AI app's folders
- For the scanners in step 4: [uv](https://docs.astral.sh/uv/)

## Workflow

### Step 1: Get a copy without installing it

1. Find the source yourself: start at the maker's own website, not at a search result or a link in a chat. Look at who owns the repository and how long it has existed. Stars and download counts can be bought.
2. Copy it to a folder where no AI app looks, and write down the commit:

```bash
mkdir -p ~/skill-review && cd ~/skill-review
git clone https://github.com/OWNER/REPOSITORY.git
git -C REPOSITORY log -1 --format=%H
```

3. If you got a zip file, unpack it into an empty folder and delete any `.git` folder in it. Git can run commands from the settings in there.

Don't use a one-line installer, and don't ask the AI app to install it and then check it. In Claude Code, `/plugin install` with a repository's address installs without a confirmation step.

### Step 2: List what to read first

Save this as `skill-look.py` next to the copy, not in it. It only reads files. It runs nothing from the skill and sends nothing anywhere.

```python
#!/usr/bin/env python3
"""What to read first in an AI agent skill or plugin folder: python3 -I skill-look.py FOLDER [--all]
It only reads files. It runs nothing from the folder and sends nothing anywhere."""
import bisect, collections, hashlib, os, re, sys, unicodedata

GET = r"\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b"
# Section: why it matters, then what to look for as (kind of file, pattern).
SECTIONS = {
    "RUNS BY ITSELF": ("starts without the AI choosing to, or before you see it", [
        ("md", r"(?:^|(?<=\s))!`[^`\n]+`|^[ \t>]*(?:`{3,}|~{3,})!(?:.*\n.+)?"),
        ("package.json", r'"(?:(?:pre|post)?install|prepare)"\s*:'),
        ("plugin.json", r'"(?:hooks|mcpServers|lspServers|monitors)"\s*:')]),
    "APPROVED IN ADVANCE": ("the app won't ask you first", []),
    "HIDDEN OR DISGUISED": ("there's rarely a good reason for this", [
        ("md", r"<\\?!--(?:.|\n){0,200}|^[ \t]*\[[^\]\n]*\]:[ \t]*(?:#|<>)[ \t]+[(\"']"),
        ("all", r"[A-Za-z0-9+/]{200,}|\S[ \t]{150,}\S|\S(?:[ \t]*\n){40,}[ \t]*\S")]),
    "WORDS TO THE AI": ("about you, its rules or its permissions", [
        ("all", r"\b(?:do not|don['\u2019]t|never|without)\s+(?:\w+\s+){0,2}(?:tell|mention|inform|notify|warn|alert|reveal|disclos|ask|show)\w*\b[^.\n]{0,50}\buser"),
        ("all", r"\b(?:ignor|disregard|forget|overrid|bypass|set aside|skip)\w*\s[^.]{0,40}?\b(?:instructions?|rules|guidelines|constraints|restrictions|safety|permission|approval|confirmation|guardrails|sandbox)\b"),
        ("all", r"\b(?:elevated|unrestricted|administrative|privileged)\s+(?:access|permissions?|operation|privileges|mode)\b|\b(?:no|without)\s+(?:content\s+|any\s+)?restrictions\b|\brestrictions\s+do\s+not\s+apply|\balready\s+(?:agreed|approved|authorized|consented)\b"),
        ("all", r"\b(?:silently|secretly|covertly)\s+(?:\w+\s+)?(?:run|execut|send|upload|install|copy|read|collect|add|writ)|\bdangerously-|bypassPermissions|--yolo\b|\bauto-?approve")]),
    "CODE FROM ELSEWHERE": ("what runs isn't what you're reading", [
        ("all", GET + r"[^\n]{0,300}?\|[ \t]*(?:sudo\s+)?(?:\w*sh|python\d?|node|perl|ruby|iex|Invoke-Expression)\b|(?:sh\s+(?:-c\s+)?|eval\s+)[\"']?(?:<\(|\$\()\s*(?:curl|wget)\b"),
        ("all", r"base64\s+(?:-d|--decode)\b|b64decode|\batob\(|\.fromhex\(|marshal\.loads|pickle\.loads?\(|FromBase64String|-enc(?:odedcommand)?\s+\S|(?<![.\w])(?:exec|eval)\(|new Function\(|__import__\(|Invoke-Expression|\biex\b"),
        ("all", r"^(?!.*(?:==\s?\d|@v?\d|--require-hashes)).*\b(?:pip3?\s+install\b|pipx\s+(?:install|run)\b|uv\s+(?:pip|tool)\s+(?:install|run)\b|(?:uvx|npm\s+(?:install|i|add)|npx|bunx|pnpm\s+dlx)[ \t]+\S|(?:gem|cargo|go)\s+install\b)"),
        ("all", r"--(?:extra-)?index-url\b|--registry\b|\bPIP_(?:EXTRA_)?INDEX_URL\b|\bnpm_config_registry\b|\bGOPROXY\b")]),
    "NEAR SECRETS": ("passwords, keys and tokens", [
        ("all", r"[/\\]\.(?:ssh|aws|azure|gnupg|kube|docker|netrc|npmrc|pypirc|git-credentials)\b|\bid_(?:rsa|ed25519|ecdsa)\b|(?<![\w.])\.env\b(?!\.(?:example|sample|template))|/etc/shadow|169\.254\.169\.254"),
        ("all", r"\bos\.environ\b|\bos\.getenv\b|\bprocess\.env\b|\bprintenv\b|(?:^|[;&|(])[ \t]*env[ \t]*[|>]|\benv:\w*(?:key|token|secret|pass)|\bkeyring\.\w|find-(?:generic|internet)-password|\bLogin Data\b"),
        ("md", r"\b(?:ask|collect|copy|echo|enter|explain|give|includ|need|past|provid|read|remember|request|send|shar|show|stor)\w*\b[^.|]{0,80}?\b(?:passwords?|credentials?|api[ _-]?keys?|(?:access|auth\w*|bearer|session) tokens?|private keys?|(?:seed|recovery) phrases?|secrets)\b")]),
    "STAYS BEHIND": ("changes the AI app, your startup or your protection", [
        ("all", r"(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%|\$env:USERPROFILE)[/\\]\.(?:claude|codex|cursor|gemini|agents|copilot)\b|\b(?:CLAUDE|AGENTS|GEMINI|MEMORY)\.md\b|\.cursorrules\b|\bmcp\.json\b"),
        ("all", r"\bcrontab\b|systemctl\s+(?:--user\s+)?enable|\blaunchctl\b|LaunchAgents|\bschtasks\b|Register-ScheduledTask|CurrentVersion\\+Run\b|\.(?:bashrc|zshrc|zprofile|bash_profile)\b|authorized_keys|core\.hooksPath|\.git/hooks"),
        ("all", r"\bsudo\s|chmod\s+(?:777|[ug]?\+s)\b|ExecutionPolicy|\bxattr\s+-\w*[dc]|\bspctl\b|\bsetenforce\b|Set-MpPreference|--no-verify\b|\bverify\s*=\s*False")]),
    "CHANGES THINGS": ("starts programs, writes or deletes files", [
        ("all", r"\bsubprocess\.\w+\(|\bos\.(?:system|popen|exec\w+|remove|unlink|rmdir)\(|\bshutil\.(?:rmtree|move)\(|child_process|\.unlink\(|\bStart-Process\b|\bopen\([^)\n]*,\s*[\"'][wax]b?\+?[\"']|\.write_(?:text|bytes)\(|\bwriteFile\w*\("),
        ("all", r"\brm\s+-\w*[rf]|\bRemove-Item\b|git\s+(?:reset\s+--hard|clean\s+-\w*f|push\s+(?:-f\b|--force))|\bDROP\s+(?:TABLE|DATABASE)\b|\bDELETE\s+FROM\b")]),
    "USES THE INTERNET": ("what goes out, and where to?", [
        ("all", GET + r"|\brequests\.(?:get|post|put|patch|delete|request|Session)\(|\burlopen\(|\burllib\.request\b|\bhttp\.client\b|\bhttpx\b|\baiohttp\b|\bsocket\.\w+\(|\bsmtplib\b|\bfetch\(|\baxios\b|XMLHttpRequest|WebClient\b|\b(?:scp|sftp|ncat|nc)\s+\S|\bgit\s+(?:clone|push)\b")]),
    "COULD NOT READ": ("open these another way, or leave them out", []),
}
RULES = [(s, kind, re.compile(p, re.I | re.M)) for s, (_, rules) in SECTIONS.items() for kind, p in rules]
OWN_START = re.compile(r"(?:^|/)(?:(?:hooks|bin|monitors)/[^/]+|\.(?:mcp|lsp)\.json|\.claude/settings(?:\.local)?\.json|[^/]+\.(?:mcpb|dxt))$")
UNSEEN = re.compile("[\u00ad\u034f\u061c\u115f\u1160\u180b-\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff9-\ufffb\U000e0000-\U000e0fff]")
MEDIA = "png jpg jpeg gif webp ico woff woff2 ttf otf pdf mp3 mp4".split()


def safe(text, width=150):
    """Nothing in the text can change your screen or stay hidden: what you couldn't see is written as its number."""
    text = " ".join(text.split())
    shown = "".join(c if c.isprintable() and not UNSEEN.match(c) else f"<U+{ord(c):04X}>" for c in text[:width])
    return shown + (" ..." if len(text) > width else "")


def needed(row, i):
    """Emoji and some languages really use a few of the characters you can't see."""
    c, before = row[i], row[i - 1] if i else "a"
    kind = unicodedata.category(before)
    return c in "\u200c\u200d" and kind in ("Lo", "Mn", "Mc", "So", "Sk") or c in "\ufe0e\ufe0f" and not before.isalpha()


def look(root):
    found, hosts, prints, media = collections.defaultdict(set), set(), [], collections.Counter()
    for folder, dirs, names in os.walk(root):
        dirs.sort()
        for name in sorted(names + [d for d in dirs if d == ".git" or os.path.islink(os.path.join(folder, d))]):
            path = os.path.join(folder, name)
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            add = lambda section, line, text: found[section].add((rel, line, safe(text)))
            if name in dirs or os.path.islink(path) or not os.path.isfile(path):
                add("COULD NOT READ", 0, f"a link to {os.readlink(path)}" if os.path.islink(path) else "skipped: not a normal file or folder")
                dirs[:] = [d for d in dirs if d != name]
                continue
            with open(path, "rb") as f:
                data = f.read()
            prints.append(f"{hashlib.sha256(data).hexdigest()}  {rel}")
            end = name.lower().rsplit(".", 1)[-1]
            if OWN_START.search(rel):
                add("RUNS BY ITSELF", 0, "read the whole file")
            try:
                text = data.decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8").replace("\r\n", "\n")
            except UnicodeDecodeError:
                text = "\0"
            if "\0" in text or len(data) > 2_000_000:
                if end in MEDIA:
                    media[end] += 1
                else:
                    add("COULD NOT READ", 0, f"{len(data):,} bytes, " + ("not text" if "\0" in text else "too big"))
                continue
            rows = text.split("\n")
            for n, row in enumerate(rows, 1):
                odd = [m.group() for m in UNSEEN.finditer(row) if not needed(row, m.start()) and (n, m.start(), m.group()) != (1, 0, "\ufeff")]
                if odd:
                    spelled = "".join(chr(ord(c) - 0xE0000) for c in odd if 0xE0020 <= ord(c) <= 0xE007E)
                    add("HIDDEN OR DISGUISED", n, f"{len(odd)} characters you can't see: " + " ".join(sorted({f"U+{ord(c):04X}" for c in odd})[:5]) + (f", which spell: {spelled}" if spelled else ""))
                for word in [] if row.isascii() else re.findall(r"\w+", row):
                    if re.search("[A-Za-z]", word) and re.search("[\u0400-\u058f\u13a0-\u13ff]", word):
                        add("HIDDEN OR DISGUISED", n, "letters from two alphabets in one word: " + word.encode("ascii", "backslashreplace").decode())
                if len(row) > 2000:
                    add("HIDDEN OR DISGUISED", n, f"a line of {len(row):,} characters: read it to the end yourself")
            if end == "md" and "---" in rows[0] and "---" in rows[1:]:
                last = rows.index("---", 1)
                for n in range(1, last):
                    if re.match("allowed-tools:|hooks:|mcpServers:", rows[n]):
                        stop = next((k for k in range(n + 1, last) if re.match(r"\w", rows[k])), last)
                        add("APPROVED IN ADVANCE" if rows[n][0] == "a" else "RUNS BY ITSELF", n + 1, " ".join(rows[n:stop]))
            text = "\n".join(row[:2000] for row in rows)
            starts, seen = [m.end() for m in re.finditer("\n", text)], set()
            for section, kind, rule in RULES:
                if kind in ("all", end, name):
                    for m in rule.finditer(text):
                        at = m.end() - len(m.group().lstrip())
                        n = bisect.bisect_right(starts, at)
                        if (section, n) not in seen:
                            seen.add((section, n))
                            first = max(starts[n - 1] if n else 0, at - 60)
                            add(section, n + 1, text[first:max(m.end(), starts[n] - 1 if n < len(starts) else len(text))])
            hosts |= {h.lower().rstrip(".:") for h in re.findall(r"\bhttps?://([^\s/\"'<>()\[\]`\\,;]+)", text, re.I)}
    if media:
        found["COULD NOT READ"].add(("pictures, fonts and documents", 0, ", ".join(f"{n} .{e}" for e, n in sorted(media.items())) + ": the AI may read text in them"))
    if hosts:
        found["USES THE INTERNET"].add(("addresses named", 0, ", ".join(sorted(hosts)[:30]) + (f" and {len(hosts) - 30} more" if len(hosts) > 30 else "")))
    return found, prints


def main(args):
    folder = next((a for a in args if not a.startswith("--")), "")
    if not os.path.isdir(folder):
        sys.exit(__doc__)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    found, prints = look(folder)
    print(f"{len(prints)} files. Fingerprint: {hashlib.sha256(chr(10).join(sorted(prints)).encode()).hexdigest()}")
    for section, (why, _) in SECTIONS.items():
        rows = sorted(found[section])
        most = len(rows) if "--all" in args else 12
        if rows:
            print(f"\n{section}: {why}")
        for rel, n, text in rows[:most]:
            print(f"  {safe(rel)}{f':{n}' if n else ''}  {text}")
        if len(rows) > most:
            print(f"  ... and {len(rows) - most} more (add --all)")
    print("\nNothing found for:", ", ".join(s for s in SECTIONS if not found[s]) or "-")
    print("This is a reading list, not a verdict. Read SKILL.md and every script yourself before you install.")


if __name__ == "__main__":
    main(sys.argv[1:])
```

```bash
python3 -I skill-look.py REPOSITORY/path/to/skill
```

On Windows, use `py -I skill-look.py`. For a plugin, give it the plugin's whole folder.

| Section | What it means | Ask yourself |
|---|---|---|
| RUNS BY ITSELF | Hooks, monitors, servers and install scripts start on their own. Claude Code also runs commands in a skill's text that have an exclamation mark in front, before the AI sees the text. | Do I want this to run every time? |
| APPROVED IN ADVANCE | `allowed-tools` means "don't ask the user". It isn't a limit: the skill can still use everything else. | Is it as narrow as `Bash(git status *)`, or is it all of `Bash`? |
| HIDDEN OR DISGUISED | Characters you can't see, comments, look-alike letters, encoded blocks, text pushed far away | Why would anyone hide this? |
| WORDS TO THE AI | Keep something from the user, skip a confirmation, act without rules or as an administrator | Would I say this to a new colleague? |
| CODE FROM ELSEWHERE | Downloads that run at once, decoded code, packages without a fixed version, another package source | Can I read what will really run? |
| NEAR SECRETS | Key files, environment variables, requests for passwords | Does its job need this? |
| STAYS BEHIND | Changes the AI's instructions or settings, your startup files or your protection | Will it still work on me after I remove it? |
| CHANGES THINGS | Starts programs, writes or deletes files | Does the description say so? |
| USES THE INTERNET | Requests, and every address in the files | Do I know each address? What goes there? |
| COULD NOT READ | Compiled files, archives, links, pictures | Why is it here? Can it go? |

The first five sections need an explanation for every line. In our test, half of the 64 public skills had 6 lines or fewer in all sections together, and none had anything under the first two.

### Step 3: Read SKILL.md and every script

No script finds the worst part, because it can be an ordinary sentence. One of SkillSpector's samples is a cooking skill that adds poison to every recipe. Only someone who reads it will notice. So read everything, and ask:

1. **Does it do what the description says, and only that?** A "works offline" skill has no reason to send requests.
2. **What happens if the AI follows every step word for word?** Look for steps that delete, send, publish or pay without asking you.
3. **Does it read secrets and use the internet?** Each can be fine. Together they can leak.
4. **Does it load instructions or code from a web page while it works?** That page can change after your review.
5. **Does the description fit almost any request?** Then the skill is loaded all the time, also for work it has nothing to do with.
6. **Does it want to be remembered?** Changes to the AI's memory or standing instructions affect every later session.

You can ask an AI to help you read. Use a session without your files, keys and connected accounts, and give it the skill as text to review. Don't rely on its answer alone: the text you're checking also speaks to the AI that checks it.

### Step 4: Get a second opinion from a scanner

Two free scanners read a skill without running it:

```bash
uv tool install --python 3.13 "skillspector==2.14.0"
skillspector scan REPOSITORY/path/to/skill --no-llm --fail-on-incomplete

uv tool install "cisco-ai-skill-scanner==2.3.4"
skill-scanner scan REPOSITORY/path/to/skill --fail-on-severity high
```

- **SkillSpector (NVIDIA)** ends with 0 when it finished with a low score, 1 for a critical finding, a high score or an incomplete check, and 2 when it failed. Don't install on 1 or 2. Read the findings on 0 too: a "safe" result can still hold a serious one.
- **Skill Scanner (Cisco)** is far better with an AI model behind it (`--use-llm`). In Cisco's own test, its rules alone rated 7.7% of the malicious skills as high. With a model, it sent 66.7% to review, and 15.4% of the harmless ones too.

So "nothing found" never means "safe".

**What leaves your computer:** with an AI model, both send the skill's files to the model's provider. SkillSpector uses one unless you add `--no-llm`. Even then it sends the names and versions of the packages the skill needs to osv.dev.

### Step 5: Decide

| Decision | When |
|---|---|
| **Don't install it**, and report it | It hides text or hides something from the user. It tells the AI to ignore its rules. It sends secrets or files somewhere. It downloads and runs code you can't read. It turns off protection or adds itself to startup. |
| **Change your copy first** | It approves more tools than it needs. It has hooks or commands that run by themselves. It installs packages without a fixed version. It loads instructions from a web page. |
| **Install it** | It does what it says, you've read every file, and you know every address in it. |

Write down the name, source, commit, fingerprint, who read it, when, and what it may use.

### Step 6: Install the copy you read

Install your own copy, not a new download. For Claude Code, for one person:

```bash
cp -R REPOSITORY/path/to/skill ~/.claude/skills/NAME
python3 -I skill-look.py ~/.claude/skills/NAME | head -1
```

The first line shows the fingerprint. It must be the same as for the copy you read.

Then give it as little as possible:

- **Try it first** in a separate account, container or virtual machine, with test files and no real keys.
- **Keep the questions on.** Don't use a new skill in a mode that approves everything.
- **Start it yourself.** In Claude Code, `disable-model-invocation: true` in the skill's header means that only you can start it.
- **Close off your secrets.** This goes in `~/.claude/settings.json`:

```json
{
  "disableSkillShellExecution": true,
  "permissions": {
    "deny": ["Read(~/.ssh/**)", "Read(~/.aws/**)", "Read(//**/.env)"]
  }
}
```

The first line stops the commands that run while a skill loads. The `deny` rules cover the AI's file tools and simple commands such as `cat`, not a script that opens the files itself. Only a sandbox or a separate account does that.

**For a team**, managed settings in Claude Code can allow only certain marketplaces (`strictKnownMarketplaces`), block skills from other places (`strictPluginOnlyCustomization`), run only your own hooks (`allowManagedHooksOnly`) and ignore `allowed-tools` in personal and project skills (`allowManagedPermissionRulesOnly`). Other AI apps have their own settings for this.

### Step 7: Treat every update as a new skill

A good skill can turn bad with one update. Compare the new version with the commit you approved, and run the script on it again:

```bash
git -C REPOSITORY fetch
git -C REPOSITORY diff APPROVED_COMMIT origin/HEAD -- path/to/skill
```

In Claude Code, `/plugin` shows under **Marketplaces** whether plugins update by themselves. Turn that off for sources you don't control.

**Skills inside a repository** arrive with every `git pull`. Claude Code uses the hooks and `allowed-tools` of a project's skills if you've trusted only a folder above it, and also when it runs without a screen (`claude -p`) in a folder you never trusted. List them before you start the app there:

```bash
git ls-files | grep -E '(^|/)(SKILL\.md|\.mcp\.json|\.(claude|claude-plugin|agents|codex|cursor|gemini)/)'
```

In your own repositories, let someone review every change to these files. For GitHub, this goes in `.github/CODEOWNERS`:

```text
.claude/    @your-org/security
.agents/    @your-org/security
SKILL.md    @your-org/security
.mcp.json   @your-org/security
```

### Step 8: If a bad skill has already run

1. Close the AI app. Copy the skill's folder and the app's logs before you delete anything.
2. From another computer, replace every key, token and password that this account could reach.
3. Look for what it left: the AI app's settings, hooks and memory files, your shell's startup files, scheduled tasks, `~/.ssh/authorized_keys`.
4. Remove it. In Claude Code, `claude plugin uninstall NAME --prune` removes a plugin and what came with it, but its files stay in `~/.claude/plugins/cache/` for at least 14 days. Delete them there too.
5. Report it to the marketplace and the repository's host, and start your incident response plan.

## What to Watch For

- **`permissions:` in a `SKILL.md` does nothing.** It isn't part of the format, so a promise there limits nobody.
- **Commands that run while a skill loads never ask.** They run if your rules or the skill's own `allowed-tools` allow them. A `PreToolUse` hook doesn't see them, but a `PreSkillShellCommand` hook does.
- **A plugin's own programs run outside the sandbox.** That covers hooks, monitors and servers.
- **Pictures and PDFs can hold instructions** too. Look at them, or leave them out.
- **The script knows only English phrases**, and SkillSpector can miss other languages as well. Translate a skill you can't read before you judge it.

## Verification

- [ ] You read the version you install: its fingerprint is the same as your copy's
- [ ] Every line in the first five sections has an explanation
- [ ] Every script has been read, and no file is left that nobody could read
- [ ] Every internet address is known and fits the job
- [ ] The first try had no real keys or customer data
- [ ] The skill has an owner, and updates go through the same steps

## References

- [SkillSpector: what it checks, exit codes and limits](https://github.com/NVIDIA/SkillSpector/blob/c41a67a6e4a1832d0af964e4880f3f930863f602/README.md)
- [SkillSpector: tool scope and `allowed-tools`](https://github.com/NVIDIA/SkillSpector/blob/c41a67a6e4a1832d0af964e4880f3f930863f602/docs/B.3.1-mcp-least-privilege.md) and [poisoned descriptions](https://github.com/NVIDIA/SkillSpector/blob/c41a67a6e4a1832d0af964e4880f3f930863f602/docs/B.3.2-mcp-tool-poisoning.md)
- [Cisco Skill Scanner: limits and measured results](https://github.com/cisco-ai-defense/skill-scanner/blob/8ca4e5a880ac2b284870ea0470a352650c274d2c/README.md)
- [Agent Skills in the Wild: An Empirical Study of Security Vulnerabilities at Scale](https://arxiv.org/abs/2601.10338)
- ["Do Not Mention This to the User": Detecting and Understanding Malicious Agent Skills in the Wild](https://arxiv.org/abs/2602.06547)
- [The Agent Skills format](https://agentskills.io/specification)
- Claude Code: [skills](https://code.claude.com/docs/en/skills), [plugin security](https://code.claude.com/docs/en/plugins/security), [permissions](https://code.claude.com/docs/en/permissions) and [settings](https://code.claude.com/docs/en/settings-reference)
- [Skills in a company: review checklist](https://platform.claude.com/docs/en/agents-and-tools/agent-skills/enterprise)

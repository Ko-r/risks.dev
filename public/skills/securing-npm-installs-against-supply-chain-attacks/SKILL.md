---
name: securing-npm-installs-against-supply-chain-attacks
description: Set up npm, pnpm, Yarn and Bun so that a hijacked package can't run code or get in unnoticed. Covers install scripts, waiting a few days before using new versions, packages from git or other addresses, protecting lockfiles such as package-lock.json, checking a package before adding it, npx and MCP servers, keeping secrets away from packages, and publishing your own packages safely. Use when setting up or reviewing a JavaScript or TypeScript project, its CI, or MCP servers that start with npx.
domain: cybersecurity
subdomain: supply-chain-security
tags:
  - npm
  - pnpm
  - yarn
  - bun
  - npx
  - supply-chain-security
  - install-scripts
  - lockfile
  - minimum-release-age
  - dependency-management
  - trusted-publishing
version: '1.0'
author: Liran Tal
license: Apache-2.0
source: https://github.com/lirantal/npm-security-best-practices/tree/749e5994c048786d56b1038eb9bb02ab91dc803e
mitre_attack:
  - T1195.001
  - T1195.002
nist_csf:
  - ID.RA-09
  - PR.PS-05
---

# Securing npm Installs Against Supply Chain Attacks

> **Note from risks.dev:** This guide was made from Liran Tal's [npm security best practices](https://github.com/lirantal/npm-security-best-practices) (Apache License 2.0). We shortened it, and checked every setting against the current documentation of npm 12, pnpm 12, Yarn 4 and Bun 1.5 in December 2026, because many defaults have changed. We also corrected two of its steps: a lockfile check that never ran when scripts were turned off, and an `npx` command that, in our test, only worked when it was started in the right folder.

## When to Use

- You're setting up or reviewing a project that installs packages from npm
- You want to know what an install can do on your computers or in your CI
- You run MCP servers or other tools with `npx`

If you think a bad package is already installed, start with `detecting-malicious-npm-packages` and `hunting-for-supply-chain-compromise` instead.

## Prerequisites

- The version of the package manager on each computer and in CI, for example from `npm --version`. What an install does depends on it.
- Permission to change the project's settings and its CI

## Workflow

### Step 1: Put the settings in the project

Newer versions are safer by default, but not everyone has the newest one. Settings in the project apply to everyone who works on it.

**npm,** in `.npmrc`:

```ini
# Fail if a package wants to run a script that nobody approved
strict-allow-scripts=true
# Only use versions that are at least 7 days old
min-release-age=7
# Only take packages from the registry
allow-git=none
allow-remote=none
```

**pnpm,** in `pnpm-workspace.yaml`:

```yaml
# In minutes: 7 days
minimumReleaseAge: 10080
# Refuse a version that was published in a less trusted way than earlier ones.
# Exceptions go in trustPolicyExclude.
trustPolicy: no-downgrade
blockExoticSubdeps: true
strictDepBuilds: true
allowBuilds:
  esbuild: true
```

**Yarn,** in `.yarnrc.yml`:

```yaml
enableScripts: false
npmMinimalAgeGate: "7d"
approvedGitRepositories: []
```

**Bun,** in `bunfig.toml`:

```toml
[install]
# In seconds: 7 days
minimumReleaseAge = 604800
```

This is what you get without them:

| | npm 12 | pnpm 12 | Yarn 4.15 and later | Bun 1.5 |
| --- | --- | --- | --- | --- |
| **Install scripts** | Skipped, with a warning | Install fails until you decide | Skipped | Run for a built-in list of known packages |
| **Waiting time** | None | 1 day | 1 day | None |
| **Packages from git** | Blocked | Only if your own `package.json` asks for them | Blocked | Allowed |

- **The npm settings need version 11.18 or newer.** Older versions ignore the ones they don't know, without telling you. For those, add `ignore-scripts=true`. It also stops your own scripts that start with `pre` or `post`.
- **npm 11 without these settings** runs install scripts and allows packages from git.
- **Older Yarn projects:** when a project comes from before Yarn 4.14 or 4.15, `yarn install` writes the old behavior into its `.yarnrc.yml`: `enableScripts: true`, `approvedGitRepositories` with `**`, and `npmMinimalAgeGate: "0"`. Look for these three and change them back.

### Step 2: Approve install scripts one by one

An install script runs with your rights as soon as the package is installed, and most hijacked packages have attacked that way. Only a few packages need one, usually to build something or download a program.

**npm** shows which ones are waiting, and adds your decision to `package.json`:

```bash
npm install-scripts ls
npm install-scripts approve esbuild
npm install-scripts deny <package>
```

An approval only counts for the version you have now, so a new version has to be approved again. Read the script first, and don't use `--all`.

| | Where to allow one package |
| --- | --- |
| **pnpm** | `allowBuilds` in `pnpm-workspace.yaml` |
| **Yarn** | `dependenciesMeta`, with `built: true`, in the main `package.json` |
| **Bun** | `trustedDependencies` in `package.json`. This replaces the built-in list, and an empty list allows none |

### Step 3: Wait before using new versions

Hijacked versions are usually found and removed within hours, so waiting a few days keeps most of them out. A longer wait isn't always better, because you also get fixes later.

**When you need a security fix right away,** make an exception for that one package, and remove it later:

| | Setting for exceptions |
| --- | --- |
| **npm** | `min-release-age-exclude` |
| **pnpm** | `minimumReleaseAgeExclude`, which can name one version |
| **Yarn** | `npmPreapprovedPackages` |
| **Bun** | `minimumReleaseAgeExcludes` |

If the fix is too new, `npm audit fix` keeps the old version, warns you and ends with an error. `pnpm audit --fix` adds the exception by itself.

**Update tools** should wait as well. Dependabot waits 3 days by default, which `cooldown` changes, but not for security updates. In Renovate, set `minimumReleaseAge`.

### Step 4: Protect the lockfile

The lockfile says exactly which files get installed, and from where. Commit it, and install only what it lists:

| | In CI |
| --- | --- |
| **npm** | `npm ci` |
| **pnpm** | `pnpm install --frozen-lockfile` |
| **Yarn** | `yarn install --immutable` |
| **Bun** | `bun install --frozen-lockfile` |

**A pull request can hide a change in it,** because hardly anyone reads a lockfile. Someone could point one package to their own file. For npm, check it in CI, in a step of its own before `npm ci`:

```bash
npx --yes lockfile-lint@5.1.1 --path package-lock.json --type npm --allowed-hosts npm --validate-https --validate-package-names --validate-integrity-strict
```

- **It often stops at three harmless names:** `string-width-cjs`, `strip-ansi-cjs` and `wrap-ansi-cjs`. The widely used `@isaacs/cliui` 8 calls `string-width`, `strip-ansi` and `wrap-ansi` that way. Add `--allowed-package-name-aliases string-width-cjs:string-width strip-ansi-cjs:strip-ansi wrap-ansi-cjs:wrap-ansi`. The check then skips those three, so look at them yourself if they change.
- **A pull request can loosen the check too.** It also reads settings from `.lockfile-lintrc`, `lockfile-lint.config.js` and `lockfile-lint` in `package.json`. Look closely at a change that adds any of these.
- **The waiting time from step 1** also applies to what this command downloads.
- **Don't make it a `preinstall` script.** Those don't run when scripts are turned off, and then nothing gets checked.
- **npm 12** refuses files from other addresses by itself, but not the wrong package from npm's own address. The check above finds both.
- **pnpm** has checked `pnpm-lock.yaml` for packages from git and other addresses since version 12.23.
- **Yarn** has `enableHardenedMode`, which compares the lockfile with the registry. It turns itself on for pull requests in public GitHub repositories.
- **Run CI for pull requests from strangers without secrets.** See `securing-github-actions-workflows`.

### Step 5: Look before you add a package

1. **Do you need it?** Current JavaScript already has `fetch`, `structuredClone` and `Set`. Every package you leave out is one less to trust, along with everything it brings in.
2. **Is the name right?** Attackers register names that look alike. AI assistants sometimes suggest packages that don't exist, and someone may have registered that name since. Copy the name from the project's own site.
3. **Who's behind it?** Look at its age, how often it's updated, and the known problems, for example in the [Snyk database](https://security.snyk.io). A new package with few downloads deserves a closer look.
4. **What's really in it?** The npm website can leave out dependencies from git and other addresses, and the code it shows can differ from what you install. List the files, or download it without installing it:

```bash
npm pack <package> --dry-run
npm pack <package>
```

Tools such as npq and Socket Firewall do some of these checks for you at each install.

**Packages of your own** should have a scope, such as `@yourcompany/tool`. Register that scope on npm so nobody else can, and set where it comes from in `.npmrc`: `@yourcompany:registry=https://npm.yourcompany.example`. More on this in `detecting-dependency-confusion`. Never put a token in a file that you commit.

### Step 6: Be careful with npx

If a tool isn't installed, `npx <tool>` downloads it and runs it right away. In a terminal it asks first. In CI, or when another program starts it, it doesn't.

**MCP servers often start this way,** so each start can run code that nobody has looked at. Install them in a folder of their own, and start only what's there:

```bash
mkdir mcp-servers
cd mcp-servers
npm init -y
npm install --save-exact <package>
```

Then use this in the settings of your AI app:

```json
{
  "command": "npx",
  "args": ["--prefix", "/home/me/mcp-servers", "--no", "--offline", "<package>"]
}
```

`--no` and `--offline` make it fail instead of downloading something. Write out the whole path, because `~` and `$HOME` don't work there. Updating is now something you do on purpose. Before you add a server, use `auditing-mcp-servers-for-tool-poisoning`.

### Step 7: Keep secrets out of reach

A package can read what you can read, even without an install script, because its code runs when your program does.

- **Keep passwords and keys out of `.env` files.** Use a secret manager that hands them to the program when it starts.
- **Use a dev container** or a separate computer for projects you don't know. Don't share your home folder with it.
- **In CI,** give the job that installs and tests no keys to publish or deploy. Do that in a separate job.

### Step 8: Publish your own packages safely

- **Turn on two-factor authentication** for everyone who can publish: `npm profile enable-2fa auth-and-writes`.
- **Use trusted publishing,** so CI needs no saved token. It works with GitHub Actions, GitLab and CircleCI, needs npm 11.5.1 and Node 22.14 or newer, and doesn't work on self-hosted runners. On GitHub, the job needs `id-token: write`.
- **Then block tokens:** in the package's settings, choose "Require two-factor authentication and disallow tokens".
- **Let a person approve each release.** Allow CI only `npm stage publish`, which needs npm 11.15 or newer. A maintainer then checks the version and approves it with two-factor authentication.
- **Provenance** shows which source code and build a version came from. With trusted publishing, npm adds it by itself on GitHub Actions and GitLab, but not on CircleCI.

## What This Doesn't Stop

- **A bad version that nobody notices for longer than your waiting time**
- **Harmful code in the package itself,** which runs when your program uses it, not at install
- **A maintainer who turns bad,** or whose account and CI are both taken over

So plan for it: know which projects use which packages, and be able to replace every key quickly.

## Verification

- `npm --version` shows 11.18 or newer on every computer and in CI. Don't rely on `npm config get`, because it shows a setting even when that version ignores it.
- `npm install-scripts ls` lists nothing that's still waiting for a decision
- In a test branch, change one `resolved` address in the lockfile to `https://example.com/test.tgz`. The check from step 4 should fail.
- `npm audit signatures` finds no package with a missing or wrong signature
- Each MCP server still starts from its folder, and `npx` with `--no --offline` fails for a package that isn't installed

## References

- [npm security best practices by Liran Tal](https://github.com/lirantal/npm-security-best-practices), the source of this guide
- [npm settings](https://docs.npmjs.com/cli/v12/using-npm/config)
- [npm install-scripts](https://docs.npmjs.com/cli/v12/commands/npm-install-scripts)
- [npm trusted publishing](https://docs.npmjs.com/trusted-publishers)
- [npm staged publishing](https://docs.npmjs.com/staged-publishing)
- [pnpm: Mitigating supply chain attacks](https://pnpm.io/supply-chain-security)
- [Yarn settings](https://yarnpkg.com/configuration/yarnrc)
- [Bun settings](https://bun.com/docs/runtime/bunfig)
- [lockfile-lint](https://github.com/lirantal/lockfile-lint)
- [Dependabot options](https://docs.github.com/en/code-security/dependabot/working-with-dependabot/dependabot-options-reference)
- [MITRE ATT&CK: Compromise Software Dependencies and Development Tools](https://attack.mitre.org/techniques/T1195/001/)

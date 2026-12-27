# Development

risks.dev is one [Cloudflare Worker](https://developers.cloudflare.com/workers/). It serves the website, the MCP servers and the guides as static files. It has no database, makes no requests to other services, and never runs anything a guide describes.

## Run it

You need [Node.js](https://nodejs.org) (we test with version 26).

```bash
npm install
npm test
npm run dev      # http://localhost:8787
```

`npm run test:live` tries every tool, prompt, guide and page on the live site. To test your own copy while `npm run dev` runs, use `npm run test:live -- http://127.0.0.1:8787`.

## Addresses

| Address | What it is |
| --- | --- |
| `POST /mcp` | MCP server with the full library |
| `POST /defense/mcp` | The same tools, with only the guides named in `src/defense-guides.json` |
| `/`, `/wiki`, `/defense`, `/support`, `/privacy` | The website. An app that asks for `text/markdown` gets `llms.txt` instead of the homepage |
| `/.well-known/search?q=` | Search without MCP |
| `/mcp/server-card`, `/.well-known/ai-catalog.json`, `/.well-known/agent-card.json` | Descriptions that AI apps read to find the server |
| `/a2a` | The same search for agent-to-agent apps |
| `/health` | Health check |

New guides stay out of the defensive library until someone has read them and added their names. [defense-left-out.md](defense-left-out.md) lists the guides that aren't in it, and why.

## Layout

```
src/                  the Worker
  index.js            entry: HTTP, CORS, optional token, static files
  mcp.js, modern.js   MCP messages, for older and current versions of MCP
  tools.js            the six tools: what they accept and return
  prompts.js          the ready-made prompts
  resources.js        guides as MCP resources and skills
  router.js           search and related guides
  words.js            how the search reads and compares words
  everyday-words.js   what the guides call things people say in other words
  defense.js          the defensive library
  discovery.js        server card, AI catalog and API catalog
  a2a.js, agent-search.js   search for apps without MCP
  *.json              lists: some are made by the build, others by hand (see below)
public/               what the site serves
  skills/             the guides, one SKILL.md each
  wiki/, *.html       pages made by the build
scripts/              the build, the daily checkup, the audit and the registry listing
  corrections/        our corrections to the original library's guides
growth/               finds and tests new guides (see growing.md)
dashboard/            a private status page
test/                 the tests
```

In `src/`, edit `defense-guides.json` and `featured-guides.json` by hand. The build makes `skills-index.json` and `skill-entries.json`.

## Search

Search looks at each guide's name, tags, subject and description, not its full text. It runs inside the Worker, uses no AI model, and sends nothing anywhere.

- **Other forms of a word:** "encrypted" also finds "encryption". `src/words.js` has the rules.
- **Everyday words:** "scam" finds phishing guides. `src/everyday-words.js` has the list, and says how to add a word. A test checks that every row can be read and that every guide word is in a guide.
- **Typing mistakes:** "ransomeware" finds ransomware guides. This only happens for words that no guide has.
- **Exact terms:** a guide that has the whole search word for word, such as "known exploited vulnerabilities", gets extra points.
- **What counts most:** a word in a guide's name counts more than one in its description, and a rare word more than a common one. A MITRE or NIST ID puts the guides that carry it first.

## Build

The pages, lists and search index are made from the guides. After changing a guide, a page or a correction, run these in order. The second one needs Python 3 with [PyYAML](https://pypi.org/project/PyYAML/).

```bash
npm run build:pages
python -I scripts/build-index.py ./public
npm run build:pages
npm test
```

The pages come twice because the first run can change a guide's header, which the search index is made from.

`build:pages` also:

- applies the corrections in `scripts/corrections/` to the original library's guides. If the original has changed one of those lines, it stops and names it. Check whether the original was fixed, and if so, remove the correction.
- puts every guide's header in a form that all apps read the same way (`scripts/tidy-headers.mjs`). Without that, some guides can't be loaded as skills.

## Change a guide

- **A guide from the original library:** add a correction to a file in `scripts/corrections/`, not to the guide. `scripts/fix-guides.mjs` explains the format. That way, copying in a newer version of the library can't undo it.
- **A guide made from another project:** see "Update a guide" in [growing.md](growing.md).

## Deploy

Only the owner can deploy to risks.dev. To run a copy of your own, change the name in `wrangler.toml`, then:

```bash
npx wrangler login
npm run deploy
```

To require a token on the MCP servers, run `npx wrangler secret put API_TOKEN`. Without it, anyone can use them. The Workers Free plan covers 100,000 requests a day.

## Release a version

1. Put the new version in `package.json`, `server.json` and `src/mcp.js`, and run `npm install --package-lock-only`.
2. Say what changed in [CHANGELOG.md](../CHANGELOG.md), then build and test.
3. Commit, push, deploy, and run `npm run test:live`.
4. Update the listing in the [MCP Registry](https://registry.modelcontextprotocol.io), which is `server.json`. Publishing needs a signing key that's kept outside this repository.

   ```bash
   node scripts/registry.mjs check
   node scripts/registry.mjs publish
   ```

5. Make a tag and a release on GitHub.

## Audit the guides

`npm run audit` reads every guide and reports code that can't be parsed, dead links, MITRE and NIST IDs that were replaced, commands and standards that are out of date, mentions of guides that don't exist, and missing credits. It only reads code and never runs it.

The report is `dashboard/output/audit.md`. Each finding is marked NEW or KNOWN. Fix the real ones, then run `npm run audit -- --accept` to remember the rest as known, in `scripts/audit-known.json`. Without network, use `npm run audit -- --offline`.

It can't tell whether a step is right, and it doesn't check Splunk or KQL searches.

## Checks that run by themselves

- **Daily:** `npm run checkup` goes through [site-checklist.md](site-checklist.md).
- **Weekly:** `npm run grow` looks for new guides and tests them. See [growing.md](growing.md).

Both only report. `npm run dashboard` makes a private page with the site's health and traffic totals, in `dashboard/output/`, which isn't in Git.

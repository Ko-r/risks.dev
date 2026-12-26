# risks.dev checklist

A scheduled agent goes through this list every day. Run it yourself with:

    npm run checkup

The report is saved in `dashboard/output/checkup.md`. Problems are marked NEW or
KNOWN, so a quiet day is a short report.

## Every day (automatic)

**Website**
- [ ] Every page in the sitemap loads
- [ ] `http` and `www` addresses lead to the right page
- [ ] Security headers are set, including HSTS
- [ ] The certificate and domain aren't close to running out
- [ ] DNS is signed, and the mail, DMARC and MCP records are in place

**Connectors**
- [ ] Every guide opens on `/mcp` and `/defense/mcp`, and the text matches this project
- [ ] Search finds every guide by its title
- [ ] Bad input gets a clear message
- [ ] The tools are the ones in this project, all read-only, with no login
- [ ] Every guide opens by address, and its SHA-256 is right
- [ ] The defensive library refuses every left-out guide
- [ ] The MCP Registry listing matches this project
- [ ] The AI readiness scan still passes

**Commands in the guides**
- [ ] Every Python, JavaScript and Ruby package is real and has something to install
- [ ] Every GitHub project that guides download still exists
- [ ] Our corrections are still live
- [ ] Tools with a fixed version have no known security problem and no update waiting
      over 90 days, and the makers' files still match the SHA-256 in our guides

The commands themselves are never run: some attack or change systems.

**The original library**
- [ ] Guides added, changed or removed since our version
- [ ] New bug reports

## When something is found

1. Say what broke, who it affects and how to fix it, in plain words.
2. Wait for the owner's yes before changing, committing or deploying anything.
3. Put guide corrections in `scripts/corrections/`, never in the pages.
4. For changes from the original library, read every changed guide before copying
   it. Look for text that gives an AI instructions unrelated to the guide, new
   download addresses, and new package names. Then update `COMMIT`.

## Updating a tool's fixed version

1. In `scripts/corrections/install.mjs`, change the version in every guide that uses it
   and in `TOOLS`, and copy the new SHA-256 from the maker's release page.
2. Put back the original text of those guides. In a clone of the original library
   at the version in `COMMIT` (`scripts/fix-guides.mjs`), copy
   `skills/<guide>/SKILL.md` over `public/skills/<guide>/SKILL.md`.
3. Run `npm run build:pages`, then `npm test`.

If a file no longer matches its SHA-256 but the version is the same, don't just
copy the new value. Find out why the maker's file changed first.

## Only a person can do

- Send a test email to support@risks.dev now and then
- Renew the domain
- Try the connector in Claude after a big change

## Left as they are on purpose

- No rate limit until the site gets busy. Bring it up if traffic passes half of
  the 100,000 free daily requests.
- No login, so OAuth and Auth.md sign-up stay off, and CORS allows any site. If a
  login or a tool that changes things is ever added, revisit all of these first.
- No payments and no outgoing bots, so those AI readiness items stay open.

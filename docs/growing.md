# Growing the library

`npm run grow` looks for new guides, tests each one and writes `dashboard/output/growth.md`. It takes about a minute. It never adds a guide, commits or deploys. You decide what goes in.

## Where it looks

- **[Splunk Security Content](https://github.com/splunk/security_content)** (Apache-2.0): thousands of tested searches for finding attacks, grouped into stories. Each story can become one guide. The report shows the five newest that no guide of ours covers yet.
- **The original library**: any guide added since our copy.
- **Projects whose guides we wrote by hand**: it says which of our guides were made from something that has changed there.
- **GitHub and the MCP Registry**: new security projects, by name only. Nothing is downloaded from them.

If a project's license file changes, the job says so and takes nothing from it until someone reads the new one.

## How each guide is tested

1. **Safe:** no hidden text, scripts, tracking pictures, real keys or broken header. Text that could give an AI orders is marked for a person to read.
2. **Unchanged:** every part of Splunk's search must still be in the guide, in the same order.
3. **Real:** its MITRE technique IDs exist, and its reference links work.
4. **Easy to find:** it comes first when you search for it, and it doesn't push another guide out of first place.
5. **Kept by Microsoft Defender:** its file is still there after it's written.

These tests don't run the searches in Splunk. Splunk does that itself, and only searches it marks as finished and tested are used.

## Add a guide

1. Read its file in `dashboard/output/candidates/` from start to end.
2. For a Splunk story, add it under `imported` in `growth/sources.json`: its name, title, subject, tags and a description in your own words. `{count}` becomes the number of searches. For a guide from the original library, copy its folder to `public/skills/`.
3. For Splunk, run `node growth/splunk.mjs`. If it says the copy is at another commit, see "Update a guide" first.
4. Run the build and the tests, as in "Build" in [development.md](development.md).
5. If it's about defending, add its name to `src/defense-guides.json` and run step 4 again. Claude's connector only shows those guides.

To stop a story from being suggested, add its name to a `declined` list next to `imported`.

## Update a guide

Splunk guides are always made from the version in `growth/sources.json`, so don't edit them by hand. When the report says one is different in a new release, change `version` and `commit` there, run steps 3 and 4 above, and read what changed with `git diff`.

The other projects' guides are written by hand. When the report names one:

1. Compare the file it names with the version in the guide's `source` link.
2. If the change matters, edit the guide. A query that's marked as unchanged must be copied exactly.
3. Put the new `commit` in `growth/sources.json` and in the `source` line of every guide from that project, and the new SHA-256 next to each file or query. `npm test` names every query that doesn't match.

## Other projects

Only use a project whose license lets us share its work with credit, such as Apache-2.0, MIT, BSD, CC0 or CC BY 4.0. Then:

1. Choose what our library doesn't have yet, and write one guide in your own words around it.
2. Read all of what you use. Check every command, field and tool name against the maker's current documentation, because other projects have mistakes too.
3. Put a note at the top that says where it's from, what you changed and what you couldn't test.
4. Add the project to `growth/sources.json`, `NOTICE` and the tables in `README.md`. For MIT and BSD, the whole license also goes at the end of the guide. For CC BY 4.0, a link to the license is enough.
5. Follow steps 4 and 5 of "Add a guide".

A guide about another company's MCP server is for people who already use it. It says which tools change things and that a person has to approve those. It never tells an AI to connect to anything.

Leave out:

- **CC BY-SA projects**, such as OWASP's cheat sheets and Trail of Bits' skills: a changed copy must carry that same license, so our library would no longer have one license.
- **Elastic's detection rules**: their license doesn't let anyone offer them as a hosted service, and this is one.
- **Other MCP servers' tools**: passing requests on to them would send people's questions to someone else and bring in tools we can't check. We take guides, not connections.

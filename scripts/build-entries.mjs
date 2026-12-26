// Writes src/skill-entries.json: each guide's own header, SHA-256 and size, which
// apps check before they load a guide as a skill. Called by build-pages.mjs,
// after the guides are corrected, so the details match the files that are served.
// https://modelcontextprotocol.io/extensions/skills/overview
import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { parseDocument } from "yaml";

export function entryFor(name, bytes) {
  const header = /^---\r?\n([^]*?)\r?\n---\r?\n/.exec(bytes.toString("utf8"))?.[1];
  if (!header) throw new Error(`${name}: the guide has no header`);
  const doc = parseDocument(header);
  const problem = doc.errors[0] ?? doc.warnings[0];
  if (problem) throw new Error(`${name}: ${problem.message}`);
  return {
    frontmatter: doc.toJS(),
    digest: `sha256:${createHash("sha256").update(bytes).digest("hex")}`,
    size: bytes.length,
  };
}

export async function buildEntries(root, names) {
  const rows = await Promise.all(
    names.map(async (name) => [name, entryFor(name, await readFile(new URL(`public/skills/${name}/SKILL.md`, root)))])
  );
  // One guide to a line, so a change to one guide is one changed line.
  const text = `{\n${rows.map(([name, entry]) => `${JSON.stringify(name)}: ${JSON.stringify(entry)}`).join(",\n")}\n}\n`;
  await writeFile(new URL("src/skill-entries.json", root), text);
  return Object.fromEntries(rows);
}

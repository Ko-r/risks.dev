// Puts each guide's header in a form that every app reads the same way.
//
// An app that loads a guide as a skill compares the guide's own header with the one
// this server lists, and refuses the guide if they differ. Claude refused each guide
// we tried whose description was in quotes over several lines, with Windows line
// endings (December 25, 2026). So such a description goes on one line after
// `description: >-`, and every file has plain line endings, as in the original library.
import { readdir, readFile, writeFile } from "node:fs/promises";
import { parseDocument } from "yaml";

// Is this value in quotes that close on a later line?
export const isWrappedQuote = (node, header) =>
  /^QUOTE/.test(node.type) && header.slice(node.range[0], node.range[1]).includes("\n");

export function tidyGuide(text) {
  const plain = text.replace(/\r\n/g, "\n");
  const header = /^---\n([^]*?)\n---\n/.exec(plain)?.[1];
  const field = header && parseDocument(header).contents?.items?.find((pair) => pair.key?.value === "description");
  const words = field?.value?.value;
  if (typeof words !== "string") return plain; // check-guide.mjs says what's wrong with it
  // Two guides end with a quote mark that was left over, on a line of its own.
  const line = words.replace(/\n\s*['"]\s*$/, "").replace(/\s+/g, " ").trim();
  if (words === line && !isWrappedQuote(field.value, header)) return plain;
  const before = header.slice(0, field.key.range[0]);
  const after = header.slice(field.value.range[1]).replace(/^\s*\n/, "");
  const tidy = [`${before}description: >-`, `  ${line}`, ...(after ? [after] : [])].join("\n");
  return plain.replace(header, () => tidy);
}

export async function tidyGuides(root) {
  const names = await readdir(new URL("public/skills/", root));
  const changed = await Promise.all(names.map(async (name) => {
    const file = new URL(`public/skills/${name}/SKILL.md`, root);
    const text = await readFile(file, "utf8");
    const tidy = tidyGuide(text);
    if (tidy !== text) await writeFile(file, tidy);
    return tidy !== text;
  }));
  return changed.filter(Boolean).length;
}

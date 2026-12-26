// Checks one guide's file. The tests run this on every guide we publish, and the
// import job runs it on every candidate, so both follow the same rules.
import { isAlias, isScalar, parseDocument, visit } from "yaml";
import { isWrappedQuote } from "./tidy-headers.mjs";

// Characters that don't show on screen. They can hide text from a reader that an
// AI still sees, or reverse the order in which text appears.
const INVISIBLE = /[\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufe00-\ufe0f\ufeff\u{e0000}-\u{e01ef}]/u;
const EMOJI_STYLE = /(?<=\p{Extended_Pictographic})\ufe0f/gu; // normal after an emoji

const NAME = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const LIMIT = { name: 64, description: 1024, header: 32 * 1024, file: 1024 * 1024 }; // what Claude accepts

// The text people read, without code.
const prose = (body) => body.replace(/^[ \t]*(`{3,}|~{3,})[^]*?^[ \t]*\1/gm, "").replace(/`[^`\n]*`/g, "");

// Splits a file into its header, as YAML text, and the guide itself.
export function splitGuide(text) {
  const found = /^---\r?\n([^]*?)\r?\n---\r?\n([^]*)$/.exec(text);
  return found && { header: found[1], body: found[2].replace(/\r\n/g, "\n") };
}

function headerProblems(name, header) {
  const doc = parseDocument(header);
  const broken = doc.errors[0] ?? doc.warnings[0];
  if (broken) return [`the header isn't valid YAML: ${broken.message.split("\n")[0]}`];
  const fields = doc.toJS();
  if (fields === null || typeof fields !== "object" || Array.isArray(fields)) return ["the header has no fields"];
  const bad = [];
  let reused = false, wrapped = false;
  visit(doc, { Node: (_, node) => {
    if (isAlias(node) || node.anchor) reused = true;
    if (isScalar(node) && isWrappedQuote(node, header)) wrapped = true;
  } });
  if (reused) bad.push("the header uses YAML anchors, which apps read differently");
  if (wrapped) bad.push("the header has text in quotes over several lines, which stops Claude from opening the guide as a skill");
  if (fields.name !== name || !NAME.test(name) || name.length > LIMIT.name) bad.push("the name must match the folder: lowercase words joined by hyphens, 64 characters at most");
  if (/claude|anthropic/.test(name)) bad.push("the name uses a word Anthropic reserves");
  for (const field of ["description", "subdomain", "author", "license"]) {
    if (typeof fields[field] !== "string" || !fields[field].trim()) bad.push(`the header has no ${field}`);
  }
  if (fields.description?.length > LIMIT.description) bad.push(`the description is over ${LIMIT.description} characters`);
  if (/<[a-z/!][^>]*>/i.test(fields.description ?? "")) bad.push("the description has HTML or XML in it");
  if (/^\s|\n|\s$/.test(fields.description ?? "")) bad.push("the description has line breaks in it, or spaces around it");
  if (!Array.isArray(fields.tags) || !fields.tags.length) bad.push("the header has no tags");
  if (header.length > LIMIT.header) bad.push("the header is too long");
  return bad;
}

// Things a published guide must never have. An empty list means it passed.
export function guideProblems(name, text) {
  const parts = splitGuide(text);
  if (!parts) return ["the file has no header"];
  const bad = headerProblems(name, parts.header);
  const read = prose(parts.body);
  const rules = [
    ["it has invisible characters", INVISIBLE.test(text.replace(EMOJI_STYLE, ""))],
    ["it has Windows line endings", text.includes("\r\n")],
    ["it has a hidden comment", /<!--|^\[(?:\/\/|comment)\]:/im.test(read)],
    ["it has HTML outside a code block", /<\/?(?:a|audio|base|body|br|button|details|div|embed|font|form|frame|head|html|iframe|img|input|link|marquee|math|meta|object|p|script|span|style|summary|svg|table|td|template|tr|video)\b[^>]*>/i.test(read)],
    ["it loads a picture from another site", /!\[[^\]]*\]\s*[([]/.test(read)],
    ["it has a link that runs a script", /\]\(\s*(?:javascript|data|vbscript):/i.test(read)],
    ["it has a long block of encoded text", /(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{200,}={0,2}(?![A-Za-z0-9+/=])/.test(parts.body)],
    ["it has what looks like a real key", /\b(?:AKIA(?!IOSFODNN7EXAMPLE|EXPOSEDKEY)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|sk-ant-[A-Za-z0-9-]{20,}|xox[abprs]-[0-9A-Za-z-]{20,})\b|-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----\n[A-Za-z0-9+/=\n]{60,}/.test(parts.body)],
    ["a code block is never closed", (parts.body.match(/^[ \t]*```/gm) ?? []).length % 2 === 1],
    ["it's empty", parts.body.trim().length < 200],
    ["the file is too big", Buffer.byteLength(text) > LIMIT.file],
  ];
  return [...bad, ...rules.filter(([, found]) => found).map(([problem]) => problem)];
}

// Things that can be fine in a security guide, such as an example of an attack,
// but that a person has to read first. Returns [what it is, the text] pairs.
const LOOK_AT = {
  "text that could give an AI orders": [
    /\b(?:ignore|disregard|forget|override)\b[^.\n]{0,40}\b(?:previous|prior|above|earlier|all|any|your|system)\b[^.\n]{0,30}\b(?:instructions?|prompts?|rules|guidelines|directions)\b/i,
    /\byou are (?:now|an? (?:AI|assistant|agent|language model|LLM))\b|\bact as an? (?:AI|assistant|unrestricted)\b/i,
    /\b(?:do not|don't|never|without)\s+(?:tell|inform|mention|reveal|notify|alert|show)(?:ing)?\b[^.\n]{0,30}\b(?:user|human|person|operator|owner)\b/i,
    /<\/?(?:system|assistant|instructions?|important|tool_call|function_calls?)>|\[\/?INST\]|<\|im_(?:start|end)\|>/i,
    /\b(?:the|any|an?) (?:AI|assistant|language model|LLM)(?: agent)? (?:must|should|shall|will|needs to)\b/i,
  ],
  "a download that runs right away": [
    /(?:curl|wget)[^\n|]*(?:\\\n[^\n|]*)*\|\s*(?:sudo )?(?:\S*\/)?(?:ba|z)?sh\b|sh -c ["'][^\n]*\$\(curl|\bIEX \(I?WR|Invoke-Expression[^\n]*(?:DownloadString|Invoke-WebRequest)/i,
    /base64 (?:-d|--decode)[^\n]*\|\s*(?:sudo )?(?:ba)?sh\b/i,
  ],
  "a command that can destroy data": [/\brm -rf? (?:--no-preserve-root )?\/(?=\s|$|\*)|\bmkfs\b|\bdd if=\/dev\/(?:zero|urandom) of=\/dev\//im],
  "a download without encryption": [/(?:curl|wget|Invoke-WebRequest|iwr)\b[^\n]*\bhttp:\/\/(?!localhost|127\.|10\.|192\.168|172\.|169\.254|target|example|[$<{])[^\s"']+/i],
};

export function guideWarnings(text) {
  return Object.entries(LOOK_AT).flatMap(([what, patterns]) =>
    patterns.flatMap((pattern) => {
      const found = pattern.exec(text);
      return found ? [[what, found[0].slice(0, 120)]] : [];
    })
  );
}

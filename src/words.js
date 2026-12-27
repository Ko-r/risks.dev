// How the search reads and compares words. Pure logic, no Worker or network dependencies.
import { EVERYDAY_WORDS } from "./everyday-words.js";

const listOf = (text) => new Set(text.trim().split(/\s+/));

// Words too general to pick a guide by. The second part is what's left of
// "doesn't", "we'll" and the like.
export const STOP = listOf(`
  a an the and or for to of in on at by from into with without as if it its be is are was were has have had
  i me my we us our you your they he she him his her them their this that these those some any all no not
  how what which when where who why do does did can could should would will may am been being
  find search show give tell list read get need want help make please about using use
  walk through explain learn know look looking best way cover covers covering step steps
  then than but so too also just very guide guides security skill skills
  don doesn didn isn aren wasn weren won couldn shouldn wouldn hasn haven ll ve re
`);

// Everyday words that say little about the subject. They count a quarter.
export const COMMON = listOf(`
  above across after again against ago almost alone along already although always among another anybody
  anyone anything anywhere apart around ask asked asks away back bad became because become before began
  begin behind below beside besides better between beyond big bit both bring brings brought call called
  came case certain clear close come comes coming common couple day days deal different done down during
  each early easily easy either else end enough etc even ever every everybody everyone everything exactly
  example far few fine first five four full further gave general gets getting given gives giving go goes
  going gone good got great group hack hacked hacker hackers hacking hacks half happen happened happening
  happens hard hardly having hear heard held here high hold holds hour hours however idea important inside
  instead itself keep keeps kept kind knew known knows large last late later least leave left less let
  lets like likely little live long longer looks lot lots low made main major makes making many matter
  matters maybe mean means meant might mind minute minutes month months more most move much must name near
  nearly necessary needed needs never new next nice night nobody none nor normal normally nothing now
  number off often ok okay old once one ones only onto open order other others otherwise ours out outside
  over own part parts past people per perhaps person place places point possible probably problem problems
  properly put puts question quick quickly quite rather real really reason recent recently regular right
  rights room run running runs said same say saying says second see seem seems seen self set several short
  showing shows side simple simply since small somebody someone something sometimes somewhere soon sort
  specific start started starts still stop stops such sudden suddenly sure take taken takes taking talk
  talking ten there thing things think third though thought three till time times today together told
  tomorrow took top toward tried true try trying turn turned twice two type under unless until up upon
  used useful user users usual usually various wanted wants week weeks well went whatever whenever whether
  while whole whom whose within word words work worked working works world worse worst worth wrong year
  years yes yesterday yet
`);

// MITRE ATT&CK and ATLAS techniques, NIST CSF and NIST AI RMF, such as T1555.003,
// AML.T0051, DE.CM-01 and MEASURE-2.7.
export const ID = /^(?:(?:aml\.)?t\d{4}(?:\.\d{3})?|(?:gv|id|pr|de|rs|rc)\.[a-z]{2}-\d{1,2}|(?:govern|map|measure|manage)-\d\.\d{1,2})$/;

// A text's words in lowercase. The full stop after a sentence isn't part of the word.
const pieces = (text) => (text || "").toLowerCase().match(/[a-z0-9+](?:[a-z0-9.+_-]*[a-z0-9+])?/g) ?? [];

// The different words of a search that say something, as they were typed.
export const tokenize = (text) => [...new Set(pieces(text))].filter((t) => t.length > 1 && !STOP.has(t));

// Every word in order, for comparing. "audit-logs" and "lsass.exe" are two words each,
// but an ID stays whole.
export function wordsOf(text) {
  const words = [];
  for (const piece of pieces(text)) {
    if (!/[-_.]/.test(piece) || ID.test(piece)) words.push(piece);
    else words.push(...piece.split(/[-_]+|(?<=[a-z0-9])\.(?=[a-z])/));
  }
  return words;
}

// Without this, they'd be taken for http, past, plan and hid.
const AS_IS = listOf("https paste plane hids");

// The endings that forms of a word differ in: what to replace, with what, and how many
// letters must be left.
const ENDINGS = [
  [/ification$/, "ify", 3],
  [/[ai]bilit(?:y|ie)$/, "abl", 3], // vulnerability, vulnerable
  [/i[sz]ation$/, "iz", 4],
  [/at(?:ion|e|or|iv|ive)?$/, "", 5], // authentication, authenticate, authenticator
  [/(?<=[st])ion$/, "", 5],
  [/ment$/, "", 6],
  [/[ae]n(?:ce|cy|t)$/, "", 5], // persistence, persistent
  [/ity$/, "", 4],
];

function cut(word, ending, instead, least) {
  const left = word.replace(ending, "");
  return left !== word && left.length >= least && /[aeiouy]/.test(left) ? left + instead : word;
}

function shorten(word) {
  if (word.length < 4 || /[^a-z]/.test(word) || AS_IS.has(word)) return word;
  if (/^analy[sz]/.test(word)) return "analyz";
  if (/^respon(?:d|se)/.test(word)) return "respon";
  const single = word
    .replace(/(?<=..)ies$/, "y")
    .replace(/(?<=ss|sh|ch|x|zz)es$/, "")
    .replace(/(?<=[^siu])s$/, "")
    .replace(/(?<=...ic)ally$/, "")
    .replace(/(?<=...e)ly$/, "")
    .replace(/(?<=....)our$/, "or") // behaviour, behavior
    .replace(/(?<=..f)ence$/, "ense"); // defence, defense
  let w = cut(single, /(?:ing|ed)$/, "", 3);
  if (w !== single) {
    if (/([bdfgkmnprt])\1$/.test(w)) w = w.slice(0, -1); // logging, log
    else if (/^[^aeiou]*[aeiouy][^aeiouywx]$/.test(w)) w += "e"; // hiding, hide
  }
  for (const rule of ENDINGS) {
    const left = cut(w, ...rule);
    if (left === w) continue;
    w = left;
    break;
  }
  return w
    .replace(/(?<=....)e$/, "")
    .replace(/(?<=....i)s$/, "z") // recognise, recognize
    .replace(/(?<=..[^aeiou])y$/, "i")
    .replace(/ll$/, "l");
}

const rows = EVERYDAY_WORDS.split("\n").filter((row) => row && !row.startsWith("#"));
const parts = (list) => list.split(",").map((t) => t.trim());

// "k8s" is "kubernetes", in the guides too.
const SAME = new Map(
  rows.filter((row) => row.includes(" = ")).flatMap((row) => {
    const [word, others] = row.split(" = ");
    return parts(others).map((other) => [shorten(other), shorten(word)]);
  })
);

// What's left of a word without its ending: "encrypted", "encrypting" and "encryption"
// all become "encrypt".
export const stem = (word) => known.get(word) ?? (SAME.get(shorten(word)) || shorten(word));

// Every word in the guides with its stem, and by first letter. What people type isn't kept.
const known = new Map();
const byLetter = new Map();
function remember(word) {
  let s = known.get(word);
  if (s === undefined) {
    known.set(word, (s = stem(word)));
    if (!byLetter.has(word[0])) byLetter.set(word[0], []);
    byLetter.get(word[0]).push(word);
  }
  return s;
}

// The stems of the words in a guide that say something.
export function stemsOf(words) {
  const found = [];
  for (const word of words) if (word.length > 1 && !STOP.has(word)) found.push(remember(word));
  return found;
}

// A phrase to look up. "Files locked" is the same as "locked files", but a phrase with a
// filler word, such as "break in", only counts in this order.
export function phraseKey(words) {
  const all = words.map(stem);
  return (words.some((word) => STOP.has(word)) ? all : all.sort()).join(" ");
}

// Everyday words -> what the guides call it. Every guide term is a list of stems.
const everyday = new Map();
const listed = new Set();
for (const row of rows.filter((r) => r.includes(": "))) {
  const [left, right] = row.split(": ").map(parts);
  const terms = left.map((term) => stemsOf(wordsOf(term)));
  for (const word of right) {
    const key = phraseKey(wordsOf(word));
    everyday.set(key, [...(everyday.get(key) ?? []), ...terms]);
    listed.add(word);
  }
}
export const LONGEST_PHRASE = Math.max(...[...everyday.keys()].map((key) => key.split(" ").length));

// What the guides call it. A common word must be in the list itself: "rights" are
// privileges, but "right" is only another form of it.
export function meaningsOf(words) {
  if (words.length === 1 && COMMON.has(words[0]) && !listed.has(words[0])) return [];
  return everyday.get(phraseKey(words)) ?? [];
}

// Is it the same word, except for one letter that's missing, extra, wrong or swapped with the next?
function almostSame(a, b) {
  if (Math.abs(a.length - b.length) > 1) return false;
  let i = 0;
  while (i < a.length && a[i] === b[i]) i++;
  const [x, y] = [a.slice(i), b.slice(i)];
  return x.slice(1) === y || x === y.slice(1) || x.slice(1) === y.slice(1) || (x[0] === y[1] && x[1] === y[0] && x.slice(2) === y.slice(2));
}

// What an unknown word could be: "ransomeware" has a typing mistake, and "encryp" isn't finished.
export function guesses(word) {
  if (word.length < 4) return [];
  const like = (byLetter.get(word[0]) ?? []).filter((k) => k.startsWith(word) || (word.length > 5 && almostSame(word, k)));
  return [...new Set(like.map(stem))];
}
